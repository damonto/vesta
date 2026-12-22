package vesta.base;

public class FieldBase {
    public short word;
    public byte small;
    public boolean enabled;
    public int wide;

    public void setWord(short value) { word = value; }
    public short readWord() { return word; }
}
