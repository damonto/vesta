package vesta.arithmetic;
public final class Arithmetic {
    public static Arithmetic[] state;
    public static short count() { return state[0] == null ? (short)0 : (short)state.length; }
}
