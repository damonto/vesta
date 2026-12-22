package vesta.peer;

import javacard.framework.AID;
import javacard.framework.Shareable;

public interface PeerIdentity extends Shareable {
    PeerIdentity echo(PeerIdentity input);
    boolean isSelf(PeerIdentity input);
    Shareable echoShareable(Shareable input);
    void tryUnsupported();
    short capacityAfterWrite(short next);
    short value();
    AID echoAid(AID input);
    void checkResult(byte action, Shareable identity);
    short resourceSize(short id);
    short inspectCla(byte cla);
    short channels();
    short transport(byte query);
    boolean seesActiveClient(AID caller);
    short durationWidth();
    boolean checksPinAndBcd();
    boolean checksOwnArrays();
    boolean checksOwnNumber();
    boolean canReadSelection();
    short sharedValue(short next, boolean write);
}
