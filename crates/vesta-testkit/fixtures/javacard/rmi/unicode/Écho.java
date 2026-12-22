package vesta.étude;

import java.rmi.Remote;
import java.rmi.RemoteException;

public interface Écho extends Remote {
    short répond(short input) throws RemoteException;
}
