package vesta.base;

public class Signal extends RuntimeException {
    public short detail;

    public Signal() {}
    public Signal(short detail) {
        this.detail = detail;
    }
}
