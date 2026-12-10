"""End-to-end 3-layer verification:
Real TSDZ2 STM8 C firmware (src/ebike_app.c)
  -> Real patched N22 ARM926 binary (C:\\Users\\mazze\\Downloads\\N22_NEW\\...bin, Unicorn ARM926)
  -> Real compiled ApexDrive Ekd01TelemetryDecoder.class (JVM).
"""
import argparse
import pathlib
import struct
import subprocess
import tempfile

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_CPU_ARM_926,
)


C_HARNESS = r"""
#include <stdio.h>
#include <string.h>
#define __CDT_PARSER__
#define __interrupt(x)
#define __asm__(x)
#define __trap
#include "config.h"
#include "ebike_app.c"
#include "common.c"

volatile uint16_t ui16_adc_voltage, ui16_adc_voltage_cut_off, ui16_adc_throttle;
volatile uint16_t ui16_hall_counter_total, ui16_adc_torque, ui16_cadence_sensor_ticks, ui16_wheel_speed_sensor_ticks;
volatile uint8_t ui8_battery_SOC_saved_flag, ui8_battery_SOC_reset_flag, ui8_g_duty_cycle, ui8_brake_state;
volatile uint8_t ui8_controller_duty_cycle_ramp_up_inverse_step, ui8_controller_duty_cycle_ramp_down_inverse_step;
volatile uint8_t ui8_adc_battery_current_filtered, ui8_controller_adc_battery_current_target;
volatile uint8_t ui8_fw_hall_counter_offset, ui8_field_weakening_enabled, ui8_controller_duty_cycle_target;

void motor_enable_pwm(void) {}
void motor_disable_pwm(void) {}
void EEPROM_controller(uint8_t a, uint8_t b) { (void)a; (void)b; }
void lights_set_state(uint8_t a) { (void)a; }
int uart_put_char(int c) { printf("%02X", c & 0xFF); return c; }

int main(void) {
    memset((void*)&m_configuration_variables, 0, sizeof(m_configuration_variables));
    m_configuration_variables.ui8_battery_SOC_percentage_8b = 180;
    m_configuration_variables.ui8_soc_percent_calculation = SOC_CALC_AUTO;
    m_configuration_variables.ui16_battery_low_voltage_cut_off_x10 = 390;
    m_configuration_variables.ui16_wheel_perimeter = WHEEL_PERIMETER;
    m_configuration_variables.ui8_riding_mode = eMTB_ASSIST_MODE;
    m_configuration_variables.ui8_street_mode_enabled = 1;
    m_configuration_variables.ui8_startup_boost_enabled = 1;
    m_configuration_variables.ui8_torque_sensor_adv_enabled = 1;
    m_configuration_variables.ui8_startup_assist_enabled = 1;
    ui8_display_ready_flag = 1;
    ui16_adc_voltage = 590; /* 51.3 V */
    ebike_app_init();
    for (int i = 0; i < 4; ++i) get_battery_voltage();
    calc_watt_hours_used();
    check_battery_soc();

    ui8_pedal_cadence_RPM = 84;
    ui16_human_power_x10 = 1850; /* 185.0 W */
    ui8_g_duty_cycle = 192;      /* 75% */
    ui8_adc_battery_current_filtered = 50; /* 8.3 A bias-corrected */
    ui16_motor_speed_erps = 412;
    ui16_adc_pedal_torque_delta = 140;
    ui8_brake_state = 0;
    ui8_field_weakening_enabled = 1;
    ui8_system_state = NO_ERROR;
    ui32_wh_since_power_on_x10 = 1234; /* 123.4 Wh */
    ui32_wh_x10 = 4567;                /* 456.7 Wh */
    ui16_battery_SOC_percentage_x10 = 724; /* 72.4% */
    ui16_battery_power_x10 = 4250; /* 425 W -> 10W code 42 -> 420W */
    ui16_oem_wheel_speed_time = 0x0110;

    for (int i = 0; i < 40; ++i) {
        ui16_ext_human_power_filtered_x10 = filter(ui16_human_power_x10, ui16_ext_human_power_filtered_x10, 8);
        ui16_battery_power_filtered_x10 = filter(ui16_battery_power_x10, ui16_battery_power_filtered_x10, 8);
    }
    ui8_ext_tx_phase = 0;
    for (int k = 0; k < 4; ++k) {
        uart_send_extended_package(); printf("\n");
        uart_send_package(); printf("\n");
    }
    return 0;
}
"""

JAVA_HARNESS = r"""
import com.mg.apexdrive.ble.Ekd01TelemetryDecoder;
import java.util.*;

public class E2EVerify {
    private static byte[] hex(String s) {
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        return b;
    }

    public static void main(String[] args) {
        Ekd01TelemetryDecoder dec = new Ekd01TelemetryDecoder();
        byte[] f0601 = hex(args[0]);
        byte[] f060a = hex(args[1]);
        byte[] stream = new byte[f0601.length + f060a.length];
        System.arraycopy(f0601, 0, stream, 0, f0601.length);
        System.arraycopy(f060a, 0, stream, f0601.length, f060a.length);
        List<byte[]> frames = new ArrayList<>();
        // Simulate 20-byte MTU ATT fragmentation!
        for (int off = 0; off < stream.length; off += 20) {
            frames.addAll(dec.accept(Arrays.copyOfRange(stream, off, Math.min(stream.length, off + 20))));
        }
        if (frames.size() != 2) throw new AssertionError("Expected 2 frames, got " + frames.size());
        dec.observePower(frames.get(0), 1000);
        if (!dec.observeExtended(frames.get(1), 1000)) throw new AssertionError("Extended frame rejected!");
        Ekd01TelemetryDecoder.ExtendedSnapshot s = dec.extendedSnapshot(1000);
        int powerW = dec.motorWatts(999, 1000);
        int soc = frames.get(0)[14] & 255;
        System.out.printf(Locale.US,
            "DECODED: SOC=%d%% MotorW=%dW Cadence=%dRPM RiderW=%dW V=%.1fV I=%.1fA Mode=%s Duty=%d%% ERPS=%d Torque=%d TempAvail=%b WhSess=%.1f WhTot=%.1f SocX10=%.1f%%%n",
            soc, powerW, s.cadenceRpm, s.humanPowerW, s.batteryVoltageV, s.batteryCurrentA,
            s.ridingModeProgramId(), s.pwmDutyPct, s.motorErps, s.pedalTorqueDelta,
            s.hasMotorTemp, s.whSession, s.whTotal, s.controllerSocPct);
        if (soc != 72) throw new AssertionError("SOC mismatch: " + soc);
        if (powerW != 420) throw new AssertionError("PowerW mismatch: " + powerW);
        if (s.cadenceRpm != 84) throw new AssertionError("Cadence mismatch");
        if (s.humanPowerW != 185) throw new AssertionError("RiderW mismatch: " + s.humanPowerW);
        if (Math.abs(s.batteryVoltageV - 51.3) > 0.05) throw new AssertionError("Voltage mismatch");
        if (Math.abs(s.batteryCurrentA - 8.3) > 0.05) throw new AssertionError("Current mismatch");
        if (!"EMTB_ASSIST".equals(s.ridingModeProgramId())) throw new AssertionError("Mode mismatch");
        if (s.pwmDutyPct != 75) throw new AssertionError("Duty mismatch");
        if (s.motorErps != 412) throw new AssertionError("ERPS mismatch");
        if (s.pedalTorqueDelta != 140) throw new AssertionError("Torque mismatch");
        if (s.hasMotorTemp) throw new AssertionError("Temp should be unavailable");
        if (Math.abs(s.whSession - 123.4) > 0.05) throw new AssertionError("WhSess mismatch");
        if (Math.abs(s.whTotal - 456.7) > 0.05) throw new AssertionError("WhTot mismatch");
        if (Math.abs(s.controllerSocPct - 72.4) > 0.05) throw new AssertionError("SocX10 mismatch");
        System.out.println("PASS: 3-LAYER END-TO-END (Real STM8 C -> Real N22_NEW ARM926 -> Real ApexDrive JVM Decoder)!");
    }
}
"""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--n22-bin", type=pathlib.Path,
                        default=pathlib.Path(r"C:\Users\mazze\Downloads\N22_NEW\EKD01_TB_PCB01_gsm_MT2502_S00.EKD01_TB_N22.bin"))
    parser.add_argument("--apex-classes", type=pathlib.Path,
                        default=pathlib.Path(r"C:\Users\mazze\Desktop\_DEV\ApexDrive\app\build\intermediates\javac\debug\compileDebugJavaWithJavac\classes"))
    args = parser.parse_args()

    repo = pathlib.Path(__file__).resolve().parent.parent
    with tempfile.TemporaryDirectory(prefix="e2e-3layer-") as d:
        tmp = pathlib.Path(d)
        c_src = tmp / "motor_emit.c"
        c_exe = tmp / "motor_emit.exe"
        bat = tmp / "run_motor.bat"
        c_src.write_text(C_HARNESS, encoding="utf-8")
        bat.write_text(
            "@echo off\r\n"
            "call \"C:\\Program Files (x86)\\Microsoft Visual Studio\\2022\\BuildTools\\Common7\\Tools\\VsDevCmd.bat\" -arch=x64 >nul\r\n"
            f"cl /nologo /std:c11 /O2 /Gy /DSTM8S105 /I\"{repo}\\src\" /I\"{repo}\\src\\STM8S_StdPeriph_Lib\\inc\" \"{c_src}\" /Fe\"{c_exe}\" /link /OPT:REF || exit /b 1\r\n"
            f"\"{c_exe}\"\r\n",
            encoding="ascii",
        )
        res = subprocess.run(["cmd", "/c", str(bat)], text=True, capture_output=True)
        if res.returncode != 0:
            print("STDOUT:", res.stdout)
            print("STDERR:", res.stderr)
            raise SystemExit(res.returncode)
        uart_lines = [line.strip() for line in res.stdout.splitlines() if len(line.strip()) == 18]
        assert len(uart_lines) == 8, res.stdout
        print("Step 1 (Motor C firmware emitted 8 UART frames):", [line[:2] for line in uart_lines])

        img = args.n22_bin.read_bytes()
        base = 0x10050000
        stop = 0x20003000
        table, demo_flag, state, settings = 0xF0300000, 0xF0320000, 0xF0321000, 0xF0322000
        batt, flags, cfg, pstate = 0xF0323000, 0xF0324000, 0xF0325000, 0xF0330000
        machine = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        machine.ctl_set_cpu_model(UC_CPU_ARM_926)
        machine.mem_map(base, (len(img) + 4095) & ~4095)
        machine.mem_write(base, img)
        machine.mem_map(0xF0000000, 0x400000)
        machine.mem_map(0x20000000, 0x4000)
        uart_q = bytearray()
        pkts = []
        getters = {
            0x1023A084: state, 0x1023A204: settings, 0x1021A8FC: batt, 0x1021A968: cfg,
            0x101F5E54: 1, 0x10245CC4: flags, 0x10215388: 2, 0x10239B64: 5,
            0x1025FF18: 0, 0x1025FFFC: 0,
        }
        stub_uart = set()

        def hk(c, a, s, u):
            r0, r1, r2, r3 = (c.reg_read(UC_ARM_REG_R0), c.reg_read(UC_ARM_REG_R1),
                              c.reg_read(UC_ARM_REG_R2), c.reg_read(UC_ARM_REG_R3))
            if a == 0x10204644:
                n = min(r1, len(uart_q))
                if n:
                    c.mem_write(r0, bytes(uart_q[:n]))
                    del uart_q[:n]
                c.reg_write(UC_ARM_REG_R0, n)
            elif a == 0x101BF428:
                c.mem_write(r0, bytes(c.mem_read(r1, r2)))
            elif a == 0x101BFE2C:
                c.mem_write(r0, bytes(r1))
            elif a == 0x101DBE78:
                c.mem_write(r0, bytes(c.mem_read(r1, r2)))
            elif a == 0x10051098:
                c.mem_write(r1, struct.pack("<I", r0))
            elif a in (0x1012FB14, 0x10231D94, 0x1015DDE0, 0x102259B4):
                pass
            elif a == 0x101DA614:
                c.mem_write(batt, bytes((r0 & 255,)))
            elif a == 0x1016B474:
                pass  # identity filter stub for instant steady-state SOC
            elif a in getters:
                c.reg_write(UC_ARM_REG_R0, getters[a])
            elif a in stub_uart:
                pass
            elif a == 0x10245D2C:
                pkts.append(bytes(c.mem_read(r2, r3)))
            else:
                return
            c.reg_write(UC_ARM_REG_PC, c.reg_read(UC_ARM_REG_LR))

        machine.hook_add(UC_HOOK_CODE, hk)

        def go(entry, r0=0):
            machine.reg_write(UC_ARM_REG_R0, r0)
            machine.reg_write(UC_ARM_REG_SP, 0x20001FF0)
            machine.reg_write(UC_ARM_REG_LR, stop | 1)
            machine.emu_start(entry | 1, stop, count=100000)
            assert machine.reg_read(UC_ARM_REG_PC) == stop
            return machine.reg_read(UC_ARM_REG_R0)

        go(0x1014DAD0, table)
        for o in (0x60, 0x5C, 0x6C):
            stub_uart.add(struct.unpack("<I", machine.mem_read(table + o, 4))[0] & ~1)
        machine.mem_write(table + 0x64, struct.pack("<I", 0x1015DF0D))
        machine.mem_write(table + 0x78, struct.pack("<I", 0x10160D95))
        machine.mem_write(0xF0213924 + 8, struct.pack("<I", demo_flag))
        machine.mem_write(0xF0213924 + 0x14, struct.pack("<I", table))
        machine.mem_write(0xF021AB44 + 0x2C, struct.pack("<I", pstate))
        machine.mem_write(0xF021AB44, b"\xff")
        machine.mem_write(pstate + 2, struct.pack("<H", 500))
        machine.mem_write(flags + 0x15, b"\x01\x01")
        machine.mem_write(0xF0209494, b"\x01\x00\x00")

        for line in uart_lines:
            uart_q.extend(bytes.fromhex(line))
            go(0x1011F7F4)
        for _ in range(4):
            go(0x1018BEF0)

        f0601 = next(p for p in pkts if p[6] == 1)
        f060a = next(p for p in pkts if p[6] == 0x0A)
        print(f"Step 2 (N22_NEW ARM926 emitted BLE):\n  0x0601 ({len(f0601)}B): {f0601.hex()}\n  0x060A ({len(f060a)}B): {f060a.hex()}")

        j_src = tmp / "E2EVerify.java"
        j_src.write_text(JAVA_HARNESS, encoding="utf-8")
        subprocess.run(["javac", "-cp", str(args.apex_classes), "-d", str(tmp), str(j_src)], check=True)
        j_res = subprocess.run(["java", "-cp", f"{tmp};{args.apex_classes}", "E2EVerify", f0601.hex(), f060a.hex()],
                               text=True, capture_output=True, check=True)
        print("Step 3 (ApexDrive JVM):\n" + j_res.stdout.strip())


if __name__ == "__main__":
    main()
