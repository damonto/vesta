package hidden.object;
import javacard.framework.APDU;
import javacard.framework.service.BasicService;
public final class Worker extends BasicService {
    public boolean processCommand(APDU apdu) { return true; }
    public boolean read(APDU apdu) { return super.processCommand(apdu); }
}
