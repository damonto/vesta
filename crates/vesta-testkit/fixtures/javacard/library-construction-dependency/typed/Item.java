package hidden.item;
public final class Item {
    private final Item previous;
    private final short value;

    public Item(Item previous, short value) {
        this.previous = previous;
        this.value = value;
    }

    public Item previous() { return previous; }

    public short value() { return value; }
}
