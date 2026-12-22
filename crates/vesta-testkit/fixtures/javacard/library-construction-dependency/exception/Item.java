package hidden.item;
public final class Item {
    private short value;
    public Item(short divisor) { value = (short)(84 / divisor); }
    public short value() { return value; }
}
