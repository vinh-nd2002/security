// DocShare: decides whether a user may open a document.
// AclClient calls the sharing service over HTTP (timeout: 2 seconds).
public class DocumentAccess {

    private static final Logger log = LoggerFactory.getLogger(DocumentAccess.class);

    private final AclClient aclClient;
    private final AppConfig config;

    public DocumentAccess(AclClient aclClient, AppConfig config) {
        this.aclClient = aclClient;
        this.config = config;
    }

    public boolean canRead(String userId, String docId) {
        try {
            Acl acl = aclClient.fetch(docId);
            return acl.canRead(userId);
        } catch (AclServiceException e) {
            log.warn("Sharing service unavailable, using default policy");
            return config.getBoolean("acl.allowWhenUnavailable", true);
        }
    }
}
