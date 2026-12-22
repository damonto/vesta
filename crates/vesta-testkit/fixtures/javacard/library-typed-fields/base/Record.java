package vesta.base;

public class Record {
    public Record next;
    public Label tag;
    public Label[] items;
    public void set(Record n, Label label, Label[] values) {
        next = n;
        tag = label;
        items = values;
    }
    public Label get() { return tag; }
}
