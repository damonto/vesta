package hidden.factory;
import hidden.item.Item;

public final class Factory {
    public static Object create(short value) {
        Item first = new Item(null, value);
        return new Item(first, (short)0x56);
    }

    public static short read(Object saved) {
        return ((Item)saved).previous().value();
    }
}
