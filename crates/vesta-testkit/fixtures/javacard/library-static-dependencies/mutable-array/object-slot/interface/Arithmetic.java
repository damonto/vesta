package vesta.arithmetic;
public final class Arithmetic implements Reading {
    public static Reading state;
    private final short value;
    public Arithmetic(short value) { this.value = value; }
    public short read() { return value; }
}
