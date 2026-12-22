package vesta.indirect;

import vesta.base.Signal;

public final class ItemArrays {
    private ItemArrays() {}

    public static boolean isItemArray(Object value) {
        return value instanceof Signal[];
    }

    public static RuntimeException[] create(short length) {
        return new Signal[length];
    }
}
