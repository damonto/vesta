package vesta.base;

public class FieldBase {
    public Object label;
    public short[] words;
    protected byte[] data;
    public void setWords(short[] next) { words = next; }
    public short[] getWords() { return words; }
}
