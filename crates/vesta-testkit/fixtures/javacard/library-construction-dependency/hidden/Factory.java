package hidden.factory;
import hidden.item.Item;
public final class Factory {
    public static Object create(short value) { return new Item(value); }
    public static short read(Object saved) { return ((Item)saved).value(); }
}
