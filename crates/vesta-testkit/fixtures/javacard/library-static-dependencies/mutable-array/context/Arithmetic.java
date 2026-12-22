package vesta.arithmetic;
public final class Arithmetic {
    private static short[] state;
    private static short[] alias;
    private Arithmetic() {}
    public static short invoke(short command, short argument) {
        switch (command) {
        case 0: state = new short[1]; state[0] = argument; return argument;
        case 1: alias = state; return (short)(alias == state && state != null ? 1 : 0);
        case 2: return alias[0];
        case 3: state[0] = argument; return argument;
        default: return state[0];
        }
    }
}
