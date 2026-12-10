import argparse
import hashlib
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

from inspect_ekd01 import verify_battery
from inspect_ekd01_power import (
    BASE,
    verify_power_extension,
    verify_processed_capture,
    verify_processed_power,
)
from patch_ekd01_power import APP_NAME, SOC_SHA256, thumb1_valid


POWER_V2_SHA256 = "a9a3c8093e29b21795ad8e41bd0d5fc59e73f0d8a0635744b7ff6ab1d287675b"

CAVE_BASE = 0x1014DB04
CAVE_END = 0x1014DC48
EXT_UART_RX_ADDR = 0x1014DB06
EXT_BLE_TICK_ADDR = 0x1014DB98
EXT_RAM_BASE = 0xF0202C28

# Executable code ranges (excluding literal pools) verified as strict ARMv5 Thumb-1 + ARMv5 BL/BLX.
ARMV5_EXT_CODE_RANGES = (
    (0x1011F7F4, 0x1011F87C),  # szts_uart_indication_read (capped RX buffer)
    (0x1012FCE8, 0x1012FD3C),  # szts_decode_9byte_frame (patched dispatch)
    (0x1014DB04, 0x1014DBD0),  # demo_noop + ext_uart_rx + ext_ble_tick (cave)
    (0x1014DBD4, 0x1014DC48),  # unused cave tail (C0 46 ARMv5 NOPs)
    (0x1015DF0C, 0x1015DF4C),  # patched SOC + Power v2 capture helper
    (0x10160D94, 0x10160DDC),  # custom whole-frame power hook
    (0x1018BEF0, 0x1018BF3C),  # 250ms BLE telemetry scheduler (patched idle slot)
    (0x101918B0, 0x1019190C),  # primary & secondary BLE senders
    (0x10197B2C, 0x10197BF6),  # primary payload builder
    (0x101E88A8, 0x101E890C),  # BLE framer
)

# Deterministic ARM926EJ-S Thumb-1 machine code for 0x1014DB04..0x1014DBD3 (208 bytes),
# verified byte-for-byte against independent LLVM clang -mcpu=arm926ej-s assembly.
CAVE_CODE_HEX = (
    "7047"                                  # 1014db04: demo_noop: bx lr
    "f8b5a8680078002841d1002c3fd020784328"  # 1014db06: ext_uart_rx prologue + demo/null/0x43 check
    "3ad001004439022938d82b4d2e003036e120"  # 1014db18: check 0x44..0x46 + load ram_base + staging[0]=0xE1
    "3070ca00521a0232b218631c072718781070"  # 1014db2a: dst = staging + 2 + idx*7, copy 7 bytes
    "01330132013ff9d101208840f27d02430029"  # 1014db3c: loop tail + seen mask bit (1<<idx) into page_status
    "06d173780133802003437370f27501e00832"  # 1014db4e: if 0x44 inc seq_44|0x80; else page_status += 8
    "f2752f0048373878012358402a00002800d0"  # 1014db60: publish_slot: next_slot = active_slot ^ 1
    "18320023f158d1500433182bfad33870f27d"  # 1014db72: copy 24B (6 words) staging -> inactive slot, flip active_slot
    "01231a4200d07b700120f8bd0220f8bd0020"  # 1014db84: if page_status&1 set ext_ready=1; return 1 / 2 / 0
    "f8bd"
    "10b5032903d9937043f09dfe10bd0a4c2000"  # 1014db98: ext_ble_tick: >3 -> 0x0609; <=3 -> check ext_ready
    "4830417800290dd001782300002900d01833"  # 1014dbaa: select active_slot (0xF0202C28 or +0x18)
    "82b018200090102006210a229af06efe02b0"  # 1014dbbc: call 0x101E88A8(0x10, 6, 0x0A, slot_ptr, 24)
    "10bd"                                  # 1014dbce: pop {r4, pc}
    "282c20f0"                              # 1014dbd0: .word 0xF0202C28 (ram_base)
)

CAVE_ASM_SOURCE = """
.syntax unified
.cpu arm926ej-s
.thumb
.text

demo_noop:
    bx lr

ext_uart_rx:
    push {r3, r4, r5, r6, r7, lr}
    ldr  r0, [r5, #8]
    ldrb r0, [r0]
    cmp  r0, #0
    bne  ret_zero
    cmp  r4, #0
    beq  ret_zero
    ldrb r0, [r4]
    cmp  r0, #0x43
    beq  ret_std
    movs r1, r0
    subs r1, #0x44
    cmp  r1, #2
    bhi  ret_zero

    ldr  r5, ram_base
    movs r6, r5
    adds r6, #0x30
    movs r0, #0xE1
    strb r0, [r6, #0]

    lsls r2, r1, #3
    subs r2, r2, r1
    adds r2, #2
    adds r2, r6, r2
    adds r3, r4, #1
    movs r7, #7
copy7_loop:
    ldrb r0, [r3]
    strb r0, [r2]
    adds r3, #1
    adds r2, #1
    subs r7, #1
    bne  copy7_loop

    movs r0, #1
    lsls r0, r1
    ldrb r2, [r6, #23]
    orrs r2, r0
    cmp  r1, #0
    bne  inc_45_46

    ldrb r3, [r6, #1]
    adds r3, #1
    movs r0, #0x80
    orrs r3, r0
    strb r3, [r6, #1]
    strb r2, [r6, #23]
    b    publish_slot

inc_45_46:
    adds r2, #8
    strb r2, [r6, #23]

publish_slot:
    movs r7, r5
    adds r7, #0x48
    ldrb r0, [r7, #0]
    movs r3, #1
    eors r0, r3
    movs r2, r5
    cmp  r0, #0
    beq  slot_ready
    adds r2, #0x18
slot_ready:
    movs r3, #0
copy24_loop:
    ldr  r1, [r6, r3]
    str  r1, [r2, r3]
    adds r3, #4
    cmp  r3, #24
    blo  copy24_loop

    strb r0, [r7, #0]
    ldrb r2, [r6, #23]
    movs r3, #1
    tst  r2, r3
    beq  ret_one
    strb r3, [r7, #1]
ret_one:
    movs r0, #1
    pop  {r3, r4, r5, r6, r7, pc}
ret_std:
    movs r0, #2
    pop  {r3, r4, r5, r6, r7, pc}
ret_zero:
    movs r0, #0
    pop  {r3, r4, r5, r6, r7, pc}

.balign 2
ext_ble_tick:
    push {r4, lr}
    cmp  r1, #3
    bls  try_send_ext
    strb r3, [r2, #2]
bl_secondary_site:
    nop
    nop
    pop  {r4, pc}
try_send_ext:
    ldr  r4, ram_base
    movs r0, r4
    adds r0, #0x48
    ldrb r1, [r0, #1]
    cmp  r1, #0
    beq  ble_done
    ldrb r1, [r0, #0]
    movs r3, r4
    cmp  r1, #0
    beq  have_slot
    adds r3, #0x18
have_slot:
    sub  sp, #8
    movs r0, #24
    str  r0, [sp, #0]
    movs r0, #0x10
    movs r1, #6
    movs r2, #0x0A
bl_framer_site:
    nop
    nop
    add  sp, #8
ble_done:
    pop  {r4, pc}

.balign 4
ram_base:
    .word 0xF0202C28
"""


def thumb1_bl(source, target):
    displacement = target - source - 4
    if displacement % 2 != 0 or not (-(1 << 22) <= displacement < (1 << 22)):
        raise ValueError(f"Out of ARMv5 Thumb-1 BL range: {source:#x} -> {target:#x}")
    first = 0xF000 | ((displacement >> 12) & 0x7FF)
    second = 0xF800 | ((displacement >> 1) & 0x7FF)
    return struct.pack("<HH", first, second)


def armv5_thumb_errors(data):
    errors = []
    for start, end in ARMV5_EXT_CODE_RANGES:
        address = start
        while address < end:
            halfword = struct.unpack_from("<H", data, address - BASE)[0]
            if halfword == 0xBF00:
                errors.append(f"{address:#x}: forbidden Thumb-2 NOP BF00")
                address += 2
                continue
            if halfword >> 11 == 0b11110:
                suffix = struct.unpack_from("<H", data, address + 2 - BASE)[0]
                if not (suffix >> 11 == 0b11111 or (suffix >> 11 == 0b11101 and not suffix & 1)):
                    errors.append(f"{address:#x}: {halfword:04x} {suffix:04x}")
                address += 4
                continue
            if not thumb1_valid(halfword):
                errors.append(f"{address:#x}: {halfword:04x}")
            address += 2
    return errors


def verify_patch_instruction_set(data):
    errors = armv5_thumb_errors(data)
    if errors:
        raise ValueError("Not valid ARMv5 Thumb-1: " + ", ".join(errors))
    print(f"PASS: strict static ARMv5 Thumb-1 validator across {len(ARMV5_EXT_CODE_RANGES)} executable ranges (zero BF00 / Thumb-2)")


def verify_assembler(clang, patched):
    objcopy = clang.with_name("llvm-objcopy.exe")
    nm = clang.with_name("llvm-nm.exe")
    with tempfile.TemporaryDirectory(prefix="ekd01-ext-isa-") as folder:
        obj = Path(folder) / "cave.o"
        raw = Path(folder) / "cave.bin"
        subprocess.run(
            [str(clang), "--target=arm-none-eabi", "-mcpu=arm926ej-s", "-x", "assembler", "-c", "-o", str(obj), "-"],
            input=CAVE_ASM_SOURCE, text=True, capture_output=True, check=True,
        )
        subprocess.run([str(objcopy), "-O", "binary", "--only-section=.text", str(obj), str(raw)],
                       capture_output=True, check=True)
        nm_out = subprocess.run([str(nm), str(obj)], text=True, capture_output=True, check=True).stdout
        syms = {parts[2]: int(parts[0], 16) for line in nm_out.splitlines()
                for parts in [line.split()] if len(parts) == 3}
        assert CAVE_BASE + syms["ext_uart_rx"] == EXT_UART_RX_ADDR
        assert CAVE_BASE + syms["ext_ble_tick"] == EXT_BLE_TICK_ADDR
        assembled = bytearray(raw.read_bytes())
        sec_off = syms["bl_secondary_site"]
        frm_off = syms["bl_framer_site"]
        assembled[sec_off:sec_off + 4] = thumb1_bl(CAVE_BASE + sec_off, 0x101918DE)
        assembled[frm_off:frm_off + 4] = thumb1_bl(CAVE_BASE + frm_off, 0x101E88A8)
        expected = bytes.fromhex(CAVE_CODE_HEX)
        if bytes(assembled) != expected:
            raise ValueError("Independent ARM926 LLVM assembly disagrees with cave machine code")
        if patched[CAVE_BASE - BASE:CAVE_BASE - BASE + len(expected)] != expected:
            raise ValueError("Patched image cave bytes disagree with LLVM assembly")

        # Independently verify hook snippets (0x1011F7F8, 0x1012FCEE, 0x1018BF30)
        hook_src = (
            ".syntax unified\n.cpu arm926ej-s\n.thumb\n.text\n"
            "movs r1, #0x7f\n"
            "cmp r0, #2\nbeq 1f\npop {r4, r5, r6, pc}\nnop\nnop\nnop\nnop\nnop\nnop\n1:\n"
            "pop {r4, pc}\nnop\nnop\n"
        )
        subprocess.run(
            [str(clang), "--target=arm-none-eabi", "-mcpu=arm926ej-s", "-x", "assembler", "-c", "-o", str(obj), "-"],
            input=hook_src, text=True, capture_output=True, check=True,
        )
        subprocess.run([str(objcopy), "-O", "binary", "--only-section=.text", str(obj), str(raw)],
                       capture_output=True, check=True)
        hook_bytes = raw.read_bytes()
        assert hook_bytes[0:2] == b"\x7f\x21"
        assert patched[0x1011F7F8 - BASE:0x1011F7FA - BASE] == hook_bytes[0:2]
        assert patched[0x1012FCF2 - BASE:0x1012FD04 - BASE] == hook_bytes[2:20]
        assert patched[0x1018BF34 - BASE:0x1018BF3A - BASE] == hook_bytes[20:26]
        print("PASS: complete cave code, literal, and hook bytes match independent ARM926EJ-S LLVM assembly")


def build_patch(baseline):
    if hashlib.sha256(baseline).hexdigest() != POWER_V2_SHA256:
        raise ValueError(f"Input must be the exact verified Power-v2 + 1% SOC N22 app ({POWER_V2_SHA256})")

    cave_bytes = bytes.fromhex(CAVE_CODE_HEX)
    cave_total = CAVE_END - CAVE_BASE
    assert len(cave_bytes) <= cave_total and (cave_total - len(cave_bytes)) % 2 == 0
    cave_padded = cave_bytes + (b"\xc0\x46" * ((cave_total - len(cave_bytes)) // 2))

    uart_hook = (
        thumb1_bl(0x1012FCEE, EXT_UART_RX_ADDR)
        + bytes.fromhex("02 28 06 d0 70 bd")
        + (b"\xc0\x46" * 6)
    )
    ble_hook = (
        thumb1_bl(0x1018BF30, EXT_BLE_TICK_ADDR)
        + bytes.fromhex("10 bd c0 46 c0 46")
    )

    changes = (
        (0x1011F7F8, bytes.fromhex("ff 21"), bytes.fromhex("7f 21")),
        (0x1012FCEE, bytes.fromhex("a8 68 00 78 00 28 04 d1 00 2c 02 d0 20 78 43 28 01 d0 00 20 70 bd"), uart_hook),
        (0x1014DB04, baseline[CAVE_BASE - BASE:CAVE_END - BASE], cave_padded),
        (0x1018BF30, bytes.fromhex("03 29 fc d9 93 70 05 f0 d2 fc"), ble_hook),
    )

    patched = bytearray(baseline)
    for address, expected, replacement in changes:
        offset = address - BASE
        if len(expected) != len(replacement) or baseline[offset:offset + len(expected)] != expected:
            raise ValueError(f"Patch precondition failed at {address:#x}")
        patched[offset:offset + len(expected)] = replacement

    assert len(patched) == len(baseline)
    return bytes(patched)


def frame_uart(stx, payload7):
    assert len(payload7) == 7
    body = bytes((stx,)) + payload7
    return body + bytes((sum(body) & 0xFF,))


def expected_ble_frame(reg, payload):
    prefix = bytes((0x55, 0xAA, len(payload), 0x10, 0x11, 0x06, reg)) + payload
    return prefix + struct.pack("<H", (~sum(prefix[2:])) & 0xFFFF)


def verify_extended_uart_and_ble(patched):
    from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
    from unicorn.arm_const import (
        UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
        UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_CPU_ARM_926,
    )

    stop = 0x20003000
    table = 0xF0300000
    demo_flag_addr = 0xF0320000
    state = 0xF0321000
    settings = 0xF0322000
    battery_state = 0xF0323000
    flags = 0xF0324000
    cfg_state = 0xF0325000
    power_state = 0xF0330000

    machine = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    machine.ctl_set_cpu_model(UC_CPU_ARM_926)
    machine.mem_map(BASE, (len(patched) + 4095) & ~4095)
    machine.mem_write(BASE, patched)
    machine.mem_map(0xF0000000, 0x400000)
    machine.mem_map(0x20000000, 0x4000)

    uart_stream = bytearray()
    timeout_resets = []
    std_calls = []
    ble_packets = []
    timer_rearms = []
    observed_handlers = {}
    getter_values = {
        0x1023A084: state,
        0x1023A204: settings,
        0x1021A8FC: battery_state,
        0x1021A968: cfg_state,
        0x101F5E54: 1,  # light ON
        0x10245CC4: flags,
        0x10215388: 2,  # brightness
        0x10239B64: 5,  # protocol id
        0x1025FF18: 0,
        0x1025FFFC: 0,
    }

    def hook(current, address, size, context):
        r0 = current.reg_read(UC_ARM_REG_R0)
        r1 = current.reg_read(UC_ARM_REG_R1)
        r2 = current.reg_read(UC_ARM_REG_R2)
        r3 = current.reg_read(UC_ARM_REG_R3)
        if address == 0x10204644:  # uart_read(dst=r0, max_len=r1)
            assert r0 + r1 <= EXT_RAM_BASE, f"UART read overflow into ext RAM: dst={r0:#x} len={r1}"
            n = min(r1, len(uart_stream))
            if n:
                current.mem_write(r0, bytes(uart_stream[:n]))
                del uart_stream[:n]
            current.reg_write(UC_ARM_REG_R0, n)
        elif address == 0x102259B4:  # debug log when uart_read returns 0
            pass
        elif address == 0x1012FB14:  # reset E30 comm timeout
            timeout_resets.append(1)
        elif address == 0x101BF428:  # memmove(dst=r0, src=r1, len=r2)
            assert r0 + r2 <= EXT_RAM_BASE
            buf = bytes(current.mem_read(r1, r2))
            current.mem_write(r0, buf)
        elif address == 0x101BFE2C:  # memset_zero(dst=r0, len=r1)
            current.mem_write(r0, bytes(r1))
        elif address == 0x101DBE78:  # memcpy(dst=r0, src=r1, len=r2)
            current.mem_write(r0, bytes(current.mem_read(r1, r2)))
        elif address == 0x10051098:  # ROM little-endian u32 serializer(val=r0, dst=r1)
            current.mem_write(r1, struct.pack("<I", r0))
        elif address == 0x10231D94:  # start_timer(id=r0, ms=r1, cb=r2)
            timer_rearms.append((r0, r1, r2))
        elif address == 0x1015DDE0:  # UI power event publish
            pass
        elif address in getter_values:
            current.reg_write(UC_ARM_REG_R0, getter_values[address])
        elif address in observed_handlers:
            std_calls.append((observed_handlers[address], r0))
        elif address == 0x10245D2C:  # GATTS transmit(type=r0, ?, ptr=r2, len=r3)
            assert r0 == 3 and r1 == 0
            ble_packets.append(bytes(current.mem_read(r2, r3)))
        else:
            return
        current.reg_write(UC_ARM_REG_PC, current.reg_read(UC_ARM_REG_LR))

    machine.hook_add(UC_HOOK_CODE, hook)

    def run(entry, r0=0, budget=100000):
        machine.reg_write(UC_ARM_REG_R0, r0)
        machine.reg_write(UC_ARM_REG_SP, 0x20001FF0)
        machine.reg_write(UC_ARM_REG_LR, stop | 1)
        machine.emu_start(entry | 1, stop, count=budget)
        assert machine.reg_read(UC_ARM_REG_PC) == stop, f"Budget exhausted in {entry:#x}"
        assert machine.reg_read(UC_ARM_REG_SP) == 0x20001FF0, f"SP imbalance in {entry:#x}"
        return machine.reg_read(UC_ARM_REG_R0)

    # 1. Verify demo_noop at 0x1014DB04 returns immediately cleanly
    run(CAVE_BASE)
    print("PASS: factory demo entry 0x1014DB04 executes clean bx lr no-op")

    # Initialize default UART callback table and fixtures
    run(0x1014DAD0, table)
    for off, name in ((0x64, "battery"), (0x60, "error"), (0x5C, "speed"), (0x6C, "power")):
        addr = struct.unpack("<I", machine.mem_read(table + off, 4))[0]
        observed_handlers[addr & ~1] = name
    # Install actual custom whole-frame power hook at table+0x78
    machine.mem_write(table + 0x78, struct.pack("<I", 0x10160D95))
    machine.mem_write(0xF0213924 + 8, struct.pack("<I", demo_flag_addr))
    machine.mem_write(0xF0213924 + 0x14, struct.pack("<I", table))
    machine.mem_write(0xF021AB44 + 0x2C, struct.pack("<I", power_state))
    machine.mem_write(power_state + 2, struct.pack("<H", 500))  # 10W scale fixture

    # Populate BLE state fixtures
    ride_fixture = bytearray(0x20)
    struct.pack_into("<HHH", ride_fixture, 0, 248, 350, 185)  # speed 24.8, max 35.0, avg 18.5
    struct.pack_into("<III", ride_fixture, 8, 600, 0x1234, 0x5678)
    ride_fixture[0x14:0x18] = bytes((3, 0, 0, 0))
    machine.mem_write(state, bytes(ride_fixture))
    machine.mem_write(settings + 1, b"\x05")
    struct.pack_into("<HH", ride_fixture, 0, 2050, 60)
    machine.mem_write(settings + 4, bytes(ride_fixture[:4]))
    machine.mem_write(battery_state, bytes((72,)))
    machine.mem_write(flags + 0x15, b"\x01\x01")
    machine.mem_write(cfg_state + 3, b"\x00")

    # Enable BLE auth ([0xF0209494]=1), OTA off ([0xF02094A0]=0)
    machine.mem_write(0xF0209494, b"\x01\x00\x00")
    machine.mem_write(0xF02094A0, b"\x00")

    # 2. Non-extended motor compatibility: 20 timer ticks before any 0x44 -> ZERO 0x060A!
    ble_packets.clear()
    for _ in range(20):
        run(0x1018BEF0)
    regs_before = [p[6] for p in ble_packets]
    assert 0x0A not in regs_before, f"Unexpected 0x060A before first 0x44: {regs_before}"
    assert regs_before.count(1) == 10 and regs_before.count(9) == 4, regs_before
    print("PASS: non-extended motor compatibility (20 BLE ticks before 0x44 -> 10x 0x0601, 4x 0x0609, 0x 0x060A)")

    # 3. Buffer cap boundary check: offer 200 garbage bytes to UART RX -> must read <= 128 and NEVER touch EXT_RAM_BASE!
    machine.mem_write(EXT_RAM_BASE, b"\xAA" * 128)
    uart_stream.extend(b"\x99" * 200)
    run(0x1011F7F4)
    assert bytes(machine.mem_read(EXT_RAM_BASE, 128)) == b"\xAA" * 128
    assert machine.mem_read(0xF0202BA0, 1)[0] == 0  # bad checksum cleared rx_len
    uart_stream.clear()
    machine.mem_write(EXT_RAM_BASE, bytes(128))
    print("PASS: UART RX 128-byte cap protects reclaimed static BSS 0xF0202C28..0xF0202CA7 under 200-byte burst")

    # 4. Rejection gates: demo_mode=1, NULL frame, bad headers (0x00, 0x47, 0x59, 0xFF)
    machine.mem_write(demo_flag_addr, b"\x01")
    machine.mem_write(0xF0310000, frame_uart(0x44, bytes(7)))
    assert run(0x1012FCE8, 0xF0310000) == 0
    machine.mem_write(demo_flag_addr, b"\x00")
    assert run(0x1012FCE8, 0) == 0
    for bad_hdr in (0x00, 0x42, 0x47, 0x59, 0xFF):
        machine.mem_write(0xF0310000, frame_uart(bad_hdr, bytes(7)))
        assert run(0x1012FCE8, 0xF0310000) == 0
    assert machine.mem_read(EXT_RAM_BASE + 0x49, 1)[0] == 0  # still not ready
    print("PASS: UART decoder preserves demo_mode, NULL, and unknown-header rejection gates")

    # 5. Arrival ordering: 0x45 alone must NOT set ext_ready; 0x46 alone must NOT set ext_ready; 0x44 sets ext_ready=1!
    p45 = struct.pack("<BHBBBB", 192, 412, 140, 0xFF, 0x7F, 0x05)  # duty=192, erps=412, torque=140, temp=0xFF, flags1=0x7F, caps=0x05
    p46 = struct.pack("<HHHB", 1234, 4567, 724, 2)                 # wh_sess=123.4, wh_tot=456.7, soc=72.4%, sys_state=2
    p44 = struct.pack("<BHHBB", 84, 185, 513, 83, 0xF4)            # cad=84, rider=185W, V=51.3V, I=8.3A, flags0=0xF4 (eMTB+all)
    p43 = bytes((0x43, 72, 0x04, 0, 25, 0, 0x10, 0x01))
    p43 += bytes((sum(p43) & 0xFF,))

    # Send 0x45 fragmented (4 + 5 bytes) through actual 0x1011F7F4!
    f45 = frame_uart(0x45, p45)
    uart_stream.extend(f45[:4])
    run(0x1011F7F4)
    assert machine.mem_read(0xF0202BA0, 1)[0] == 4
    uart_stream.extend(f45[4:])
    run(0x1011F7F4)
    assert machine.mem_read(0xF0202BA0, 1)[0] == 0
    assert machine.mem_read(EXT_RAM_BASE + 0x49, 1)[0] == 0, "0x45 before 0x44 must not enable 0x060A yet"
    assert len(std_calls) == 0 and len(timeout_resets) == 1

    # Send 0x46 + 0x44 COALESCED (18 bytes in one UART burst) through 0x1011F7F4!
    f46 = frame_uart(0x46, p46)
    f44 = frame_uart(0x44, p44)
    uart_stream.extend(f46 + f44)
    run(0x1011F7F4)  # processes 0x46, shifts 0x44 down to rx_buf[0..8]
    assert machine.mem_read(0xF0202BA0, 1)[0] == 9
    assert machine.mem_read(EXT_RAM_BASE + 0x49, 1)[0] == 0  # still waiting for 0x44
    # Next indication brings 0x43 (so rx_buf has 0x44 + 0x43)
    uart_stream.extend(p43)
    run(0x1011F7F4)  # processes 0x44 -> ext_ready becomes 1! shifts 0x43 down
    assert machine.mem_read(EXT_RAM_BASE + 0x49, 1)[0] == 1
    assert len(std_calls) == 0
    # Next indication brings another 0x44 -> processes shifted 0x43!
    uart_stream.extend(f44)
    run(0x1011F7F4)  # processes 0x43!
    assert [c[0] for c in std_calls] == ["battery", "error", "speed", "power"]
    assert std_calls[0][1] == 72 and std_calls[3][1] == 25
    # Verify Power v2 capture STILL ran on 0x43!
    assert struct.unpack("<H", machine.mem_read(0xF0209481, 2))[0] == 250
    assert machine.mem_read(0xF020946F, 1)[0] == 0x81
    # Flush final shifted 0x44 with clean 0x43
    uart_stream.clear()
    machine.mem_write(0xF0202BA0, b"\x00")
    print("PASS: fragmented + coalesced 0x43/0x44/0x45/0x46 UART RX framing preserves Power v2 & 1% SOC")

    # 6. Verify 0x060A BLE frame contents, CRC16, double-buffer slot flip, and exact 20-tick scheduler cadence!
    machine.mem_write(0xF0209494, b"\x01\x00\x00")  # reset timer tick counters
    ble_packets.clear()
    for tick in range(20):
        run(0x1018BEF0)
    regs_after = [p[6] for p in ble_packets]
    # Expected steady pattern: 0x0A, 0x01, 0x0A, 0x01, 0x09, 0x01, 0x0A, 0x01, 0x09, 0x01, ...
    expected_regs = [0x0A, 1, 0x0A, 1, 9, 1, 0x0A, 1, 9, 1, 0x0A, 1, 9, 1, 0x0A, 1, 9, 1, 0x0A, 1]
    assert regs_after == expected_regs, (regs_after, expected_regs)

    ext_frames = [p for p in ble_packets if p[6] == 0x0A]
    expected_payload = (
        bytes((0xE1, 0x81))  # magic v1 + seq_44 (1 frame processed -> 0x81)
        + p44 + p45 + p46
        + bytes((0x17,))     # page_status: seen=0b111 (0x07) + 2x (0x45 & 0x46) -> 2*8 = 0x10 -> 0x17!
    )
    assert len(expected_payload) == 24
    expected_pkt = expected_ble_frame(0x0A, expected_payload)
    assert len(expected_pkt) == 33
    assert ext_frames[0] == expected_pkt, (ext_frames[0].hex(), expected_pkt.hex())

    # Verify primary 0x0601 frame still matches Power v2 format (30 bytes, SOC=72, watts=250)!
    prim_frames = [p for p in ble_packets if p[6] == 1]
    assert len(prim_frames[0]) == 30 and prim_frames[0][2] == 21
    assert prim_frames[0][14] == 72
    assert prim_frames[0][8] == 0x81
    assert struct.unpack_from("<H", prim_frames[0], 26)[0] == 250
    print("PASS: 250ms BLE scheduler emits 0x0601 (30B @ 2Hz), 0x0609 (25B @ 1Hz), 0x060A (33B @ 1Hz) with exact payload & CRC16")

    # 7. Verify sequence wraparound (300 frames of 0x44, 0x45, 0x46) + atomic double-buffer alternation!
    prev_slot = machine.mem_read(EXT_RAM_BASE + 0x48, 1)[0]
    for step in range(300):
        cad = step % 121
        hw = step * 3
        v10 = 400 + (step % 150)
        i10 = step % 200
        f0 = step & 0xFF
        f44_i = frame_uart(0x44, struct.pack("<BHHBB", cad, hw, v10, i10, f0))
        uart_stream.extend(f44_i)
        run(0x1011F7F4)
        cur_slot = machine.mem_read(EXT_RAM_BASE + 0x48, 1)[0]
        assert cur_slot == (prev_slot ^ 1), "Double-buffer slot did not alternate!"
        prev_slot = cur_slot
        slot_ptr = EXT_RAM_BASE + (24 if cur_slot else 0)
        slot_data = bytes(machine.mem_read(slot_ptr, 24))
        assert slot_data[0] == 0xE1
        assert slot_data[1] == (0x80 | ((step + 2) & 0x7F))
        assert slot_data[2] == cad
        assert struct.unpack_from("<HHBB", slot_data, 3) == (hw, v10, i10, f0)
    # Also wrap 0x45/0x46 upper 5-bit counter past 32 updates and verify lower 3 seen bits stay 0b111!
    for step in range(40):
        f45_i = frame_uart(0x45, struct.pack("<BHBBBB", step & 0xFF, 100 + step, step & 0xFF, 45, 0x55, 0x27))
        uart_stream.extend(f45_i)
        run(0x1011F7F4)
        cur_slot = machine.mem_read(EXT_RAM_BASE + 0x48, 1)[0]
        slot_data = bytes(machine.mem_read(EXT_RAM_BASE + (24 if cur_slot else 0), 24))
        assert (slot_data[23] & 0x07) == 0x07, f"Seen bits corrupted during counter wrap: {slot_data[23]:#x}"
    print("PASS: 300-frame seq_44 wraparound (0x80..0xFF), 40-frame page_status wraparound, and lock-free double-buffer slot flip")

    # 8. Verify OTA & unauthenticated suppression
    ble_packets.clear()
    machine.mem_write(0xF0209494, b"\x00")  # not authenticated
    for _ in range(6):
        run(0x1018BEF0)
    assert len(ble_packets) == 0
    machine.mem_write(0xF0209494, b"\x01")
    machine.mem_write(0xF02094A0, b"\x01")  # OTA active
    for _ in range(6):
        run(0x1018BEF0)
    assert len(ble_packets) == 0
    print("PASS: BLE unauthenticated and OTA-active states cleanly suppress 0x060A")


def verify_all(patched, soc_only_path=None, clang=None):
    verify_patch_instruction_set(patched)
    if clang:
        verify_assembler(clang, patched)
    verify_battery(patched, BASE, direct_soc=True)
    verify_processed_power(patched)
    verify_processed_capture(patched)
    if soc_only_path and soc_only_path.exists():
        soc_only = soc_only_path.read_bytes()
        assert hashlib.sha256(soc_only).hexdigest() == SOC_SHA256
        verify_power_extension(soc_only, physical_image=patched)
    verify_extended_uart_and_ble(patched)


def main():
    parser = argparse.ArgumentParser(
        description="Build and offline-verify the EKD01 N22 1% SOC + Power v2 + Extended Telemetry v1 (0x060A) package. Never flashes hardware."
    )
    parser.add_argument("source_package", type=Path, help="Verified Power-v2 + 1% SOC N22 package directory")
    parser.add_argument("--output-dir", type=Path, help="Empty target directory to write the complete 6-file patched bundle")
    parser.add_argument("--soc-backup", type=Path,
                        default=Path(__file__).resolve().parent.parent / "bin" / "ekd01-soc-before-power" / APP_NAME,
                        help="Optional SOC-only baseline for Power v2 diff regression")
    parser.add_argument("--check-assembler", type=Path, help="LLVM clang.exe for independent ARM926EJ-S assembly verification")
    parser.add_argument("--force", action="store_true", help="Allow writing into an existing output directory")
    args = parser.parse_args()

    source_app = args.source_package / APP_NAME
    baseline = source_app.read_bytes()
    patched = build_patch(baseline)
    verify_all(patched, soc_only_path=args.soc_backup, clang=args.check_assembler)

    digest = hashlib.sha256(patched).hexdigest()
    diff_bytes = sum(a != b for a, b in zip(baseline, patched))
    print(f"Extended N22 SHA-256: {digest}")
    print(f"Image size: {len(patched)} bytes; differing bytes vs Power-v2 baseline: {diff_bytes}")

    if args.output_dir:
        args.output_dir.mkdir(parents=True, exist_ok=True)
        existing = list(args.output_dir.iterdir())
        if existing and not args.force:
            raise SystemExit(f"Refusing to write into non-empty directory {args.output_dir} without --force")
        copied = []
        for item in sorted(args.source_package.iterdir()):
            if not item.is_file():
                continue
            dest = args.output_dir / item.name
            if item.name == APP_NAME:
                dest.write_bytes(patched)
            else:
                shutil.copy2(item, dest)
                assert hashlib.sha256(dest.read_bytes()).hexdigest() == hashlib.sha256(item.read_bytes()).hexdigest()
            copied.append(item.name)
        print(f"Wrote {len(copied)} package files to {args.output_dir}: {copied}")
        # Readback verification straight from disk!
        disk_app = (args.output_dir / APP_NAME).read_bytes()
        assert hashlib.sha256(disk_app).hexdigest() == digest
        verify_all(disk_app, soc_only_path=args.soc_backup, clang=args.check_assembler)
        print(f"PASS: on-disk readback at {args.output_dir / APP_NAME} passed all ISA, assembler, SOC, Power v2, and Extended Telemetry v1 checks!")


if __name__ == "__main__":
    main()
