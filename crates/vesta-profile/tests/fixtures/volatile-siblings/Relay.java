package vesta.scratchapi;
import javacard.framework.Shareable;

public interface Relay extends Shareable {
    byte[] exchange(byte[] previous);
}
