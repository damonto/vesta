package hidden.factory;
import hidden.item.Item;

public final class Factory {
    public static Object create(short selector) {
        return selector == 0 ? new Item() : new Item((short)68, 0x10004);
    }

    public static short read(Object saved) { return ((Item)saved).value(); }
}
