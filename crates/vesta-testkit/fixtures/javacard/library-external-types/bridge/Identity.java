package vesta.bridge;

import vesta.items.Item;
import vesta.items.Named;

public final class Identity {
    public Item saved;
    public Item[] values;

    public Named named;
    public Named[] names;

    public Identity() {}

    public static Named name(Named value) { return value; }

    public static Named[] names(short length) { return new Named[length]; }

    public static Item[] create(short length) {
        return new Item[length];
    }

    public static Item item(Item value) {
        return value;
    }

    public static Item[] items(Item[] values) {
        return values;
    }
}
