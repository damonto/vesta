package vesta.base;

public class Record {
    public short total;

    public Record() {
        this((short)9, 41);
    }

    public Record(short value, int delta) {
        this((short)(value + delta));
        total += 7;
    }

    private Record(short sum) {
        total = (short)(sum * 2);
    }
}
