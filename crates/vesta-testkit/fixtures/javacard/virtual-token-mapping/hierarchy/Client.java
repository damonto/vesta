package hidden.hierarchy;
public final class Client extends Base {
    public short read() { return 41; }
    public short extra() { return 11; }
    public static void install(byte[] b, short o, byte n) { new Client().register(); }
}
