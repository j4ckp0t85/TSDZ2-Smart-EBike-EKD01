import java.awt.Component;
import java.awt.Graphics2D;
import java.awt.image.BufferedImage;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import javax.imageio.ImageIO;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.SwingUtilities;

public class ConfiguratorSocPercentModeTest {
    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    private static Object field(TSDZ2_Configurator configurator, String name) throws Exception {
        Field field = TSDZ2_Configurator.class.getDeclaredField(name);
        field.setAccessible(true);
        return field.get(configurator);
    }

    private static List<String> writeFlags(TSDZ2_Configurator configurator, boolean enabled, boolean extended) {
        StringWriter settings = new StringWriter();
        StringWriter config = new StringWriter();
        configurator.writeEkd01SocSettings(new PrintWriter(settings), new PrintWriter(config));
        String sep = System.lineSeparator();
        check(settings.toString().trim().equals("false" + sep + enabled + sep + extended),
                "Preset compatibility slot, direct-SOC, or extended-telemetry flag mismatch: " + settings);
        check(config.toString().trim().equals(
                "#define EKD01_SOC_PERCENT_MODE " + (enabled ? "1" : "0") + sep
                + "#define EKD01_EXTENDED_TELEMETRY " + (extended ? "1" : "0")),
                "Generated header defines mismatch: " + config);
        return List.of(settings.toString().trim().split("\\R"));
    }

    private static List<String> writeFlags(TSDZ2_Configurator configurator, boolean enabled) {
        return writeFlags(configurator, enabled, false);
    }

    private static void runTests() throws Exception {
        List<String> legacy = Files.readAllLines(Paths.get("experimental settings", "20261009-165544CEST.ini"),
                StandardCharsets.UTF_8);
        check(legacy.size() == 161, "Legacy preset fixture changed");
        Path saved = Files.createTempFile("configurator-soc-percent-", ".ini");
        TSDZ2_Configurator configurator = new TSDZ2_Configurator();
        try {
            JCheckBox percent = (JCheckBox)field(configurator, "CB_EKD01_SOC_PERCENT_MODE");
            JCheckBox extended = (JCheckBox)field(configurator, "CB_EKD01_EXTENDED_TELEMETRY");
            JComboBox<?> display = (JComboBox<?>)field(configurator, "JCB_DISPLAY_TYPE");
            JComboBox<?> motor = (JComboBox<?>)field(configurator, "JCB_MOTOR_TYPE");
            Path legacyFixture = Paths.get("experimental settings", "20261009-165544CEST.ini");
            configurator.loadSettings(legacyFixture.toFile());
            check(!percent.isSelected() && !extended.isSelected(), "Legacy presets must leave direct SOC and extended off");
            writeFlags(configurator, false, false);

            List<String> oldPreset = new ArrayList<>(legacy);
            oldPreset.add("true");
            Files.write(saved, oldPreset, StandardCharsets.UTF_8);
            percent.setSelected(true);
            configurator.loadSettings(saved.toFile());
            check(!percent.isSelected() && !extended.isSelected(), "Retired preset flag must not enable direct SOC or extended");
            writeFlags(configurator, false, false);

            display.setSelectedIndex(TSDZ2_Configurator.EKD01);
            motor.setSelectedIndex(TSDZ2_Configurator.TSDZ2_48V);
            check(!extended.isEnabled(), "Extended telemetry must remain disabled until Direct 1% SOC is selected");
            percent.doClick();
            check(percent.isSelected() && percent.isEnabled(), "Direct-SOC option must be selectable");
            check(extended.isEnabled() && !extended.isSelected(), "Extended telemetry must enable when Direct 1% SOC is on");
            extended.doClick();
            check(extended.isSelected(), "Extended telemetry must be selectable");
            List<String> directPreset = new ArrayList<>(legacy);
            directPreset.addAll(writeFlags(configurator, true, true));
            Files.write(saved, directPreset, StandardCharsets.UTF_8);
            extended.setSelected(false);
            percent.setSelected(false);
            configurator.loadSettings(saved.toFile());
            check(percent.isSelected() && extended.isSelected(), "Enabled direct-SOC + extended preset did not round-trip");
            writeFlags(configurator, true, true);

            // Unchecking direct SOC must clear and disable extended telemetry
            percent.doClick();
            check(!percent.isSelected() && !extended.isSelected() && !extended.isEnabled(),
                    "Disabling Direct 1% SOC must clear and disable Extended telemetry");
            writeFlags(configurator, false, false);

            // Old 163-line direct-only preset leaves extended off
            List<String> directOnly = new ArrayList<>(legacy);
            directOnly.add("true");
            directOnly.add("true");
            Files.write(saved, directOnly, StandardCharsets.UTF_8);
            configurator.loadSettings(saved.toFile());
            check(percent.isSelected() && !extended.isSelected() && extended.isEnabled(),
                    "Old direct-only preset must keep direct SOC on and extended off");
            writeFlags(configurator, true, false);

            extended.setSelected(true);
            configurator.boolTSDZ8headerRead = true;
            motor.setSelectedIndex(TSDZ2_Configurator.TSDZ8);
            check(!percent.isEnabled() && !percent.isSelected() && !extended.isEnabled() && !extended.isSelected(),
                    "TSDZ8 must clear and disable direct SOC and extended");
            percent.setSelected(true);
            extended.setSelected(true);
            writeFlags(configurator, false, false);
            extended.setSelected(false);
            percent.setSelected(false);
            motor.setSelectedIndex(TSDZ2_Configurator.TSDZ2_48V);
            check(percent.isEnabled() && !percent.isSelected() && !extended.isEnabled(), "Returning to TSDZ2 must not silently opt in");

            for (int type = TSDZ2_Configurator.VLCD5; type < TSDZ2_Configurator.EKD01; ++type) {
                display.setSelectedIndex(TSDZ2_Configurator.EKD01);
                percent.setSelected(true);
                extended.setSelected(true);
                display.setSelectedIndex(type);
                check(!percent.isEnabled() && !percent.isSelected() && !extended.isEnabled() && !extended.isSelected(),
                        "Non-EKD01 must clear and disable direct SOC and extended");
                percent.setSelected(true);
                extended.setSelected(true);
                writeFlags(configurator, false, false);
                extended.setSelected(false);
                percent.setSelected(false);
            }

            display.setSelectedIndex(TSDZ2_Configurator.EKD01);
            directPreset = new ArrayList<>(legacy);
            directPreset.addAll(writeFlags(configurator, false, false));
            Files.write(saved, directPreset, StandardCharsets.UTF_8);
            percent.setSelected(true);
            extended.setSelected(true);
            configurator.loadSettings(saved.toFile());
            check(!percent.isSelected() && !extended.isSelected(), "Disabled preset did not round-trip");
            percent.setSelected(true);
            extended.setSelected(true);
            configurator.loadSettings(legacyFixture.toFile());
            check(!percent.isSelected() && !extended.isSelected(), "Loading a legacy preset must clear a previous opt-in");

            percent.setSelected(true);
            extended.setSelected(true);
            configurator.setVisible(true);
            configurator.validate();
            for (JCheckBox cb : new JCheckBox[]{percent, extended}) {
                check(cb.isShowing(), cb.getText() + " is not visible");
                for (Component ancestor = cb.getParent(); ancestor != null; ancestor = ancestor.getParent()) {
                    java.awt.Rectangle bounds = SwingUtilities.convertRectangle(cb.getParent(), cb.getBounds(), ancestor);
                    check(ancestor.contains(bounds.x, bounds.y)
                            && ancestor.contains(bounds.x + bounds.width - 1, bounds.y + bounds.height - 1),
                            cb.getText() + " clipped by " + ancestor.getClass().getSimpleName());
                }
                check(cb.getWidth() >= cb.getPreferredSize().width, cb.getText() + " label is clipped");
                for (Component sibling : cb.getParent().getComponents()) {
                    if (sibling != cb && sibling.isVisible()) {
                        check(!cb.getBounds().intersects(sibling.getBounds()), cb.getText() + " overlaps another control");
                    }
                }
            }
            BufferedImage screenshot = new BufferedImage(configurator.getWidth(), configurator.getHeight(), BufferedImage.TYPE_INT_RGB);
            Graphics2D graphics = screenshot.createGraphics();
            configurator.paintAll(graphics);
            graphics.dispose();
            ImageIO.write(screenshot, "png", Paths.get("bin", "configurator-soc-percent.png").toFile());
            System.out.println("PASS: direct-SOC + extended telemetry presets/defines, older preset compatibility, motor/display gating, Nimbus visibility");
        } finally {
            configurator.dispose();
            Files.deleteIfExists(saved);
        }
    }

    public static void main(String[] args) throws Exception {
        for (javax.swing.UIManager.LookAndFeelInfo info : javax.swing.UIManager.getInstalledLookAndFeels()) {
            if ("Nimbus".equals(info.getName())) {
                javax.swing.UIManager.setLookAndFeel(info.getClassName());
                break;
            }
        }
        SwingUtilities.invokeAndWait(() -> {
            try {
                runTests();
            } catch (Exception exception) {
                throw new RuntimeException(exception);
            }
        });
    }
}