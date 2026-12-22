package vesta.fieldprobe;
public class FieldBase {
    protected static short counter;
    public FieldBase() {}
    public static short read() { return counter; }
}
