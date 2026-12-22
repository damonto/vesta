package vesta.demo;

import java.rmi.Remote;
import java.rmi.RemoteException;

public interface WideAdder extends Remote {
    boolean echo(boolean value) throws RemoteException;
    byte echo(byte value) throws RemoteException;
    boolean[] echo(boolean[] values) throws RemoteException;
    byte[] echo(byte[] values) throws RemoteException;
    short sum(byte[] a, byte[] b, byte[] c, byte[] d, byte[] e, byte[] f, byte[] g, byte[] h) throws RemoteException;
    WideAdder next(boolean present) throws RemoteException;
    byte[] zeros(short count) throws RemoteException;
    int[] echo(int[] words) throws RemoteException;
    int add(int left, short offset, int right) throws RemoteException;
}
