package hidden.remote;
public interface Reading extends java.rmi.Remote {
    short read() throws java.rmi.RemoteException;
}
