package vesta.globalapi;
import javacard.framework.Shareable;

public interface Relay extends Shareable {
    byte[] owned();
    Object echo(Object value);
    Object make();
    boolean abortWith(Object value);
    Object[] wrap(Object value);
    byte lifetime(Object value);
    Object[] objects(Object[] input);
    byte[] exchange(byte[] command, byte[] data, byte[] alias);
}
