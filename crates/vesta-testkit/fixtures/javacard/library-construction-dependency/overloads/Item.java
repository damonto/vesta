package hidden.item;
public final class Item {
    private final short value;

    public Item() { this((short)4, 38); }

    public Item(short prefix, int suffix) {
        value = (short)(prefix + (short)(suffix >> 16) + (short)suffix);
    }

    public short value() { return value; }
}
