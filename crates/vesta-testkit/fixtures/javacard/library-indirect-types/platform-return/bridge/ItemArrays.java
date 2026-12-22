package vesta.indirect;



public final class ItemArrays {
    private ItemArrays() {}

    public static boolean isItemArray(Object value) {
        return value instanceof RuntimeException[];
    }

    public static Exception[] create(short length) {
        return new RuntimeException[length];
    }
}
