package vesta.base;

public final class Ops {
    private Ops() {}
    public static Label identity(Label value) { return value; }
    public static Label[] create(short size) { return new Label[size]; }
    public static Label[] replace(Label[] array, Label value) {
        array[0] = value;
        return array;
    }
    public static Label first(Label[] array) { return array[0]; }
}
