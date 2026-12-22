package hidden.base;
class Base {
    private final short count;

    Base(short count) { this.count = count; }
    short value() { return count; }
    short inherited() { return value(); }
}
