package vesta.base;

public class Record {
    public short total;

    public Record() { total = 73; }
    public Record(short value, int delta) {
        super();
        if (delta < 0) value = (short)-value;
        total = (short)(value + (short)delta);
    }
}
