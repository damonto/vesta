package vesta.indirect;

import vesta.items.Item;

public final class ItemArrays {
    private ItemArrays() {}

    public static boolean isItemArray(Object value) {
        return value instanceof Item[];
    }

    public static Object[] create(short length) {
        return new Item[length];
    }
}
