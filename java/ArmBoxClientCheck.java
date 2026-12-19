import java.util.HashMap;
import java.util.Map;
import org.armbox.ArmBoxClient;

/** Self-check run by `cargo test` (tests/java.rs): args = armbox binary, ARMBOX_HOME. Exit 0 = all checks passed. */
public class ArmBoxClientCheck {
    static void check(boolean c, String what) {
        if (!c) {
            System.err.println("FAILED: " + what);
            System.exit(1);
        }
    }

    public static void main(String[] a) throws Exception {
        Map<String, String> env = new HashMap<>();
        env.put("ARMBOX_HOME", a[1]);
        ArmBoxClient c = new ArmBoxClient(a[0], env, 60);
        check(c.version().startsWith("armbox 0.6"), "version: " + c.version());
        check(c.listVms().isEmpty(), "fresh store has no VMs");
        ArmBoxClient.Result bad = c.run("definitely-not-a-command");
        check(!bad.ok() && !bad.stderr.isEmpty(), "unknown command fails with a message");
        check(c.validateJson().contains("\"schema\":\"armbox-validate/1\""), "validate json");
        boolean threw = false;
        try {
            c.guestInfo("ghost");
        } catch (java.io.IOException e) {
            threw = e.getMessage().contains("ghost");
        }
        check(threw, "guest info of a missing VM raises IOException naming the VM");
        System.out.println("java client OK");
    }
}
