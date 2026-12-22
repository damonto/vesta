package vesta.demo;

import java.rmi.Remote;

public interface Failure extends Remote {
    void fail(byte type) throws Throwable;
}
