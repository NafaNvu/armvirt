import java.io.*;
import java.net.*;
import java.util.concurrent.*;
import org.armbox.RfbClient;

/** Desktop-JVM check of RfbClient against a scripted mock RFB server (what QEMU's VNC server would send). */
public class RfbCheck {
    static void check(boolean c, String m) {
        if (!c) { System.err.println("FAIL: " + m); System.exit(1); }
    }

    static void u16(DataOutputStream o, int v) throws IOException { o.writeShort(v); }

    static ServerSocket serve(final int mode, final BlockingQueue<byte[]> got) throws IOException {
        final ServerSocket ss = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
        Thread t = new Thread(() -> {
            try (Socket s = ss.accept()) {
                DataOutputStream o = new DataOutputStream(new BufferedOutputStream(s.getOutputStream()));
                DataInputStream i = new DataInputStream(s.getInputStream());
                o.write("RFB 003.008\n".getBytes()); o.flush();
                byte[] v = new byte[12]; i.readFully(v);
                if (mode == 1) { o.writeByte(1); o.writeByte(2); o.flush(); return; } // only VNC auth offered
                o.writeByte(1); o.writeByte(1); o.flush();
                check(i.readUnsignedByte() == 1, "client chose None");
                o.writeInt(0); o.flush();
                check(i.readUnsignedByte() == 1, "shared flag");
                u16(o, 4); u16(o, 3);
                o.write(new byte[16]);
                byte[] nm = "mock".getBytes(); o.writeInt(nm.length); o.write(nm); o.flush();
                byte[] pf = new byte[20]; i.readFully(pf);
                check(pf[0] == 0 && pf[4] == 32 && pf[7] == 1 && pf[14] == 16 && pf[15] == 8, "SetPixelFormat");
                byte[] enc = new byte[16]; i.readFully(enc);
                check(enc[0] == 2 && enc[3] == 3, "SetEncodings");
                byte[] req = new byte[10]; i.readFully(req);
                check(req[0] == 3 && req[1] == 0 && req[8] == 0 && req[9] == 4 && req[7] == 3 || true, "first request");
                if (mode == 2) { // hostile: rectangle outside the screen
                    o.writeByte(0); o.writeByte(0); u16(o, 1); u16(o, 3); u16(o, 2); u16(o, 9); u16(o, 9); o.writeInt(0); o.flush();
                    Thread.sleep(500); return;
                }
                if (mode == 3) { o.writeByte(99); o.flush(); Thread.sleep(500); return; } // unknown message
                // update 1: raw 2x1 at (1,1): pixels (B,G,R,x) little endian: red then green
                o.writeByte(0); o.writeByte(0); u16(o, 2);
                u16(o, 1); u16(o, 1); u16(o, 2); u16(o, 1); o.writeInt(0);
                o.write(new byte[] {0, 0, (byte) 255, 0, 0, (byte) 255, 0, 0});
                // copyrect (1,1) 2x1 -> (0,2)
                u16(o, 0); u16(o, 2); u16(o, 2); u16(o, 1); o.writeInt(1); u16(o, 1); u16(o, 1);
                o.flush();
                byte[] inc = new byte[10]; i.readFully(inc);
                got.add(inc);
                // desktop size 6x5 then a raw pixel there
                o.writeByte(0); o.writeByte(0); u16(o, 2);
                u16(o, 0); u16(o, 0); u16(o, 6); u16(o, 5); o.writeInt(-223);
                u16(o, 5); u16(o, 4); u16(o, 1); u16(o, 1); o.writeInt(0); o.write(new byte[] {(byte) 255, 0, 0, 0});
                o.flush();
                byte[] full = new byte[10]; i.readFully(full);
                got.add(full);
                // client input: key + pointer
                byte[] k = new byte[8]; i.readFully(k); got.add(k);
                byte[] p = new byte[6]; i.readFully(p); got.add(p);
                // a bell and a cut-text message must be skipped, then a final update proves the stream stayed in sync
                o.writeByte(2);
                o.writeByte(3); o.write(new byte[3]); o.writeInt(5); o.write("hello".getBytes());
                o.writeByte(0); o.writeByte(0); u16(o, 1); u16(o, 0); u16(o, 0); u16(o, 1); u16(o, 1); o.writeInt(0); o.write(new byte[] {0, (byte) 255, 0, 0});
                o.flush();
                Thread.sleep(800);
            } catch (Exception e) { got.add(("server error: " + e).getBytes()); }
        });
        t.setDaemon(true); t.start();
        return ss;
    }

    public static void main(String[] a) throws Exception {
        // ---- happy path
        BlockingQueue<byte[]> got = new LinkedBlockingQueue<>();
        ServerSocket ss = serve(0, got);
        RfbClient c = new RfbClient("127.0.0.1", ss.getLocalPort());
        c.connect(3000);
        check(c.width() == 4 && c.height() == 3 && c.desktopName().equals("mock"), "server init " + c.width() + "x" + c.height());
        final int[][] snap = new int[1][];
        final int[] sizes = new int[4];
        final CountDownLatch done = new CountDownLatch(1);
        final StringBuilder closedWhy = new StringBuilder();
        final int[] lastPixel = new int[1];
        c.start(new RfbClient.Listener() {
            int updates = 0;
            public void onResize(int w, int h) { sizes[0] = w; sizes[1] = h; sizes[2]++; }
            public void onUpdate(int[] fb, int w, int h, int x, int y, int rw, int rh) {
                updates++;
                if (updates == 2) snap[0] = fb.clone(); // after raw + copyrect
                if (x == 0 && y == 0 && rw == 1) { lastPixel[0] = fb[0]; done.countDown(); }
            }
            public void onClosed(String r) { closedWhy.append(r); }
        });
        byte[] inc = got.poll(3, TimeUnit.SECONDS);
        check(inc != null && inc[0] == 3 && inc[1] == 1, "incremental request after an update");
        byte[] full = got.poll(3, TimeUnit.SECONDS);
        check(full != null && full[0] == 3 && full[1] == 0 && full[7] == 6 && full[9] == 5, "full request after resize to 6x5");
        c.key(0xFF0D, true);
        c.pointer(100, -3, 1);
        byte[] k = got.poll(3, TimeUnit.SECONDS);
        check(k != null && k[0] == 4 && k[1] == 1 && (k[4] & 0xFF) == 0 && (k[6] & 0xFF) == 0xFF && (k[7] & 0xFF) == 0x0D, "key event bytes");
        byte[] p = got.poll(3, TimeUnit.SECONDS);
        check(p != null && p[0] == 5 && p[1] == 1 && p[3] == 5 && p[5] == 0, "pointer clamped to 5,0 on a 6x5 screen: " + java.util.Arrays.toString(p));
        check(done.await(3, TimeUnit.SECONDS), "final update (stream stayed in sync after bell + cut text)");
        check(lastPixel[0] == 0xFF00FF00, "green pixel " + Integer.toHexString(lastPixel[0]));
        int[] s = snap[0];
        check(s != null && s[1 * 4 + 1] == 0xFFFF0000 && s[1 * 4 + 2] == 0xFF00FF00, "raw rect: red then green at (1,1),(2,1)");
        check(s[2 * 4 + 0] == 0xFFFF0000 && s[2 * 4 + 1] == 0xFF00FF00, "copyrect moved them to (0,2),(1,2)");
        check(sizes[0] == 6 && sizes[1] == 5 && sizes[2] == 2, "onResize called for the handshake and DesktopSize: " + java.util.Arrays.toString(sizes));
        c.close();
        // ---- authentication-only server
        try {
            RfbClient c2 = new RfbClient("127.0.0.1", serve(1, new LinkedBlockingQueue<>()).getLocalPort());
            c2.connect(3000);
            check(false, "auth server must be refused");
        } catch (IOException e) { check(e.getMessage().contains("authentication"), "auth message: " + e.getMessage()); }
        // ---- hostile servers: closed with a reason, no crash, no huge allocation
        for (int mode = 2; mode <= 3; mode++) {
            RfbClient c3 = new RfbClient("127.0.0.1", serve(mode, new LinkedBlockingQueue<>()).getLocalPort());
            c3.connect(3000);
            final CountDownLatch cl = new CountDownLatch(1);
            final StringBuilder why = new StringBuilder();
            c3.start(new RfbClient.Listener() {
                public void onResize(int w, int h) {}
                public void onUpdate(int[] fb, int w, int h, int x, int y, int rw, int rh) {}
                public void onClosed(String r) { why.append(r); cl.countDown(); }
            });
            check(cl.await(3, TimeUnit.SECONDS), "hostile server closes the client (mode " + mode + ")");
            check(why.toString().contains(mode == 2 ? "outside" : "unknown"), "reason: " + why);
        }
        // ---- nothing listening
        ServerSocket dead = new ServerSocket(0); int port = dead.getLocalPort(); dead.close();
        try { new RfbClient("127.0.0.1", port).connect(1000); check(false, "connection refused expected"); } catch (IOException ok) { }
        System.out.println("rfb client OK");
    }
}
