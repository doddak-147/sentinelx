namespace SentinelX.LabTransport;

public sealed record RecoverySpoolProof(string WorkspaceId, string AgentId, string StreamId, long CheckpointSequence,
    string CheckpointHead, long CapturedThrough, string CapturedHead);
