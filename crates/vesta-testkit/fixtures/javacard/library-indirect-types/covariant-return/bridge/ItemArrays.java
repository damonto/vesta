package vesta.indirect;

import vesta.child.Child;
import vesta.items.Parent;

public final class ItemArrays {
    private ItemArrays() {}

    public static boolean isItemArray(Object value) {
        return value instanceof Child[] && value instanceof Parent[];
    }

    public static Parent[] create(short length) {
        return new Child[length];
    }
}
