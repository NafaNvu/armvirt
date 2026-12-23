package org.armbox;

import java.io.BufferedInputStream;
import java.io.Closeable;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

/**
 * Minimal VNC (RFB 3.8) client for the screen of an ArmBox/QEMU guest (ArmBox 0.9). java.base only, so the same class
 * runs on Android and on a desktop JVM (tests/java.rs tests it against a mock server).
 *
 * Supports: security type "None" (QEMU's default on 127.0.0.1), Raw / CopyRect / DesktopSize encodings, 32-bit
 * true-colour pixels (0x00RRGGBB, alpha forced to 0xFF), key and pointer events. Not supported: passwords/VeNCrypt,
 * compressed encodings (Tight, ZRLE), clipboard. Everything is bounds-checked: a hostile or corrupt server can only
 * make the connection fail, not crash or exhaust memory.
 */
public final class RfbClient implements Closeable {
    /** Callbacks run on the reader thread. */
    public interface Listener {
        /** The remote screen size changed (also called once after the handshake). The framebuffer was reallocated. */
        void onResize(int width, int height);

        /** A rectangle of {@code fb} (row-major ARGB, stride = width) changed. */
        void onUpdate(int[] fb, int width, int height, int x, int y, int w, int h);

        void onClosed(String reason);
    }

    private static final int MAX_PIXELS = 64 * 1024 * 1024; // 8K x 8K
    private final String host;
    private final int port;
    private Socket sock;
    private DataInputStream in;
    private OutputStream out;
    private volatile boolean closed;
    private Thread reader;
    private int[] fb = new int[0];
    private int width;
    private int height;
    private String name = "";

    public RfbClient(String host, int port) {
        this.host = host;
        this.port = port;
    }

    public int width() {
        return width;
    }

    public int height() {
        return height;
    }

    public String desktopName() {
        return name;
    }

    /** Connects and performs the handshake. Throws on failure. */
    public void connect(int timeoutMs) throws IOException {
        sock = new Socket();
        sock.connect(new InetSocketAddress(host, port), timeoutMs);
        sock.setTcpNoDelay(true);
        sock.setSoTimeout(timeoutMs);
        in = new DataInputStream(new BufferedInputStream(sock.getInputStream(), 1 << 16));
        out = sock.getOutputStream();
        byte[] ver = new byte[12];
        in.readFully(ver);
        String v = new String(ver, StandardCharsets.US_ASCII);
        if (!v.startsWith("RFB 003.")) {
            throw new IOException("not a VNC server (greeting '" + v.trim() + "')");
        }
        int minor = Integer.parseInt(v.substring(8, 11).trim().isEmpty() ? "3" : v.substring(8, 11));
        out.write((minor >= 8 ? "RFB 003.008\n" : "RFB 003.003\n").getBytes(StandardCharsets.US_ASCII));
        out.flush();
        if (minor >= 7) {
            int n = in.readUnsignedByte();
            if (n == 0) {
                throw new IOException("server refused: " + readReason());
            }
            boolean none = false;
            for (int i = 0; i < n; i++) {
                none |= in.readUnsignedByte() == 1;
            }
            if (!none) {
                throw new IOException("the VNC server requires authentication (only 'None' is supported)");
            }
            out.write(1);
            out.flush();
            if (minor >= 8) {
                if (in.readInt() != 0) {
                    throw new IOException("security failed: " + readReason());
                }
            }
        } else {
            int sec = in.readInt();
            if (sec != 1) {
                throw new IOException("the VNC server requires authentication (only 'None' is supported)");
            }
        }
        out.write(1); // ClientInit: shared
        out.flush();
        width = in.readUnsignedShort();
        height = in.readUnsignedShort();
        in.skipBytes(16); // server pixel format: we set our own below
        int nl = in.readInt();
        if (nl < 0 || nl > 4096) {
            throw new IOException("bad desktop name length");
        }
        byte[] nb = new byte[nl];
        in.readFully(nb);
        name = new String(nb, StandardCharsets.UTF_8);
        alloc(width, height);
        // SetPixelFormat: 32 bpp, depth 24, little endian, true colour, R<<16 G<<8 B
        byte[] pf = new byte[20];
        pf[0] = 0;
        pf[4] = 32;
        pf[5] = 24;
        pf[6] = 0;
        pf[7] = 1;
        pf[8] = 0;
        pf[9] = (byte) 255;
        pf[10] = 0;
        pf[11] = (byte) 255;
        pf[12] = 0;
        pf[13] = (byte) 255;
        pf[14] = 16;
        pf[15] = 8;
        pf[16] = 0;
        out.write(pf);
        // SetEncodings: Raw, CopyRect, DesktopSize (pseudo)
        byte[] enc = new byte[4 + 12];
        enc[0] = 2;
        enc[3] = 3;
        putInt(enc, 4, 0);
        putInt(enc, 8, 1);
        putInt(enc, 12, -223);
        out.write(enc);
        out.flush();
        sock.setSoTimeout(0);
    }

    private String readReason() throws IOException {
        int n = in.readInt();
        if (n < 0 || n > 4096) {
            return "(unreadable reason)";
        }
        byte[] b = new byte[n];
        in.readFully(b);
        return new String(b, StandardCharsets.UTF_8);
    }

    private static void putInt(byte[] b, int o, int v) {
        b[o] = (byte) (v >>> 24);
        b[o + 1] = (byte) (v >>> 16);
        b[o + 2] = (byte) (v >>> 8);
        b[o + 3] = (byte) v;
    }

    private void alloc(int w, int h) throws IOException {
        if (w <= 0 || h <= 0 || (long) w * h > MAX_PIXELS) {
            throw new IOException("unreasonable screen size " + w + "x" + h);
        }
        width = w;
        height = h;
        fb = new int[w * h];
    }

    /** Starts the reader thread; the first full update is requested immediately. */
    public void start(final Listener l) {
        reader = new Thread(() -> {
            String why = "closed";
            try {
                l.onResize(width, height);
                request(false);
                loop(l);
            } catch (IOException | RuntimeException e) {
                why = closed ? "closed" : String.valueOf(e.getMessage());
            }
            closed = true;
            try {
                sock.close();
            } catch (IOException ignored) {
            }
            l.onClosed(why);
        }, "rfb-reader");
        reader.setDaemon(true);
        reader.start();
    }

    private void loop(Listener l) throws IOException {
        while (!closed) {
            int type = in.readUnsignedByte();
            switch (type) {
                case 0: { // FramebufferUpdate
                    in.skipBytes(1);
                    int n = in.readUnsignedShort();
                    boolean resized = false;
                    for (int i = 0; i < n; i++) {
                        int x = in.readUnsignedShort();
                        int y = in.readUnsignedShort();
                        int w = in.readUnsignedShort();
                        int h = in.readUnsignedShort();
                        int e = in.readInt();
                        if (e == -223) { // DesktopSize: the rectangle holds the new size
                            alloc(w, h);
                            l.onResize(w, h);
                            resized = true;
                            continue;
                        }
                        if (x + w > width || y + h > height) {
                            throw new IOException("rectangle outside the screen");
                        }
                        if (e == 0) {
                            byte[] row = new byte[w * 4];
                            for (int r = 0; r < h; r++) {
                                in.readFully(row);
                                int o = (y + r) * width + x;
                                for (int c = 0; c < w; c++) {
                                    int p = c * 4;
                                    fb[o + c] = 0xFF000000 | ((row[p + 2] & 0xFF) << 16) | ((row[p + 1] & 0xFF) << 8) | (row[p] & 0xFF);
                                }
                            }
                        } else if (e == 1) {
                            int sx = in.readUnsignedShort();
                            int sy = in.readUnsignedShort();
                            if (sx + w > width || sy + h > height) {
                                throw new IOException("copy source outside the screen");
                            }
                            int[] tmp = new int[w * h];
                            for (int r = 0; r < h; r++) {
                                System.arraycopy(fb, (sy + r) * width + sx, tmp, r * w, w);
                            }
                            for (int r = 0; r < h; r++) {
                                System.arraycopy(tmp, r * w, fb, (y + r) * width + x, w);
                            }
                        } else {
                            throw new IOException("unsupported encoding " + e);
                        }
                        l.onUpdate(fb, width, height, x, y, w, h);
                    }
                    request(!resized);
                    break;
                }
                case 1: { // SetColorMapEntries (unused for true colour): skip
                    in.skipBytes(1);
                    in.readUnsignedShort();
                    int n = in.readUnsignedShort();
                    in.skipBytes(n * 6);
                    break;
                }
                case 2: // Bell
                    break;
                case 3: { // ServerCutText
                    in.skipBytes(3);
                    int n = in.readInt();
                    if (n < 0 || n > (1 << 24)) {
                        throw new IOException("bad clipboard length");
                    }
                    in.skipBytes(n);
                    break;
                }
                default:
                    throw new IOException("unknown server message " + type);
            }
        }
    }

    private synchronized void request(boolean incremental) throws IOException {
        byte[] m = new byte[10];
        m[0] = 3;
        m[1] = (byte) (incremental ? 1 : 0);
        m[6] = (byte) (width >> 8);
        m[7] = (byte) width;
        m[8] = (byte) (height >> 8);
        m[9] = (byte) height;
        out.write(m);
        out.flush();
    }

    /** X11 keysym press/release. */
    public synchronized void key(int keysym, boolean down) {
        byte[] m = new byte[8];
        m[0] = 4;
        m[1] = (byte) (down ? 1 : 0);
        putInt(m, 4, keysym);
        send(m);
    }

    /** Pointer position (screen pixels) with button mask (1 = left, 2 = middle, 4 = right, 8/16 = wheel up/down). */
    public synchronized void pointer(int x, int y, int buttons) {
        x = Math.max(0, Math.min(width - 1, x));
        y = Math.max(0, Math.min(height - 1, y));
        byte[] m = new byte[6];
        m[0] = 5;
        m[1] = (byte) buttons;
        m[2] = (byte) (x >> 8);
        m[3] = (byte) x;
        m[4] = (byte) (y >> 8);
        m[5] = (byte) y;
        send(m);
    }

    private void send(byte[] m) {
        if (closed || out == null) {
            return;
        }
        try {
            out.write(m);
            out.flush();
        } catch (IOException e) {
            close();
        }
    }

    @Override
    public void close() {
        closed = true;
        try {
            if (sock != null) {
                sock.close();
            }
        } catch (IOException ignored) {
        }
    }
}
