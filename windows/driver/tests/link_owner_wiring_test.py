from pathlib import Path

root = Path(__file__).resolve().parent.parent
source = (root / "ndis_skeleton.c").read_text(encoding="utf-8")
project = (root / "KermariaVpnLab.vcxproj").read_text(encoding="utf-8")
init = source[source.index("NDIS_STATUS KvpInitialize("):source.index("VOID KvpHalt(")]
halt = source[source.index("VOID KvpHalt("):source.index("VOID KvpUnload(")]
pause = source[source.index("NDIS_STATUS KvpPause("):source.index("NDIS_STATUS KvpRestart(")]
restart = source[source.index("NDIS_STATUS KvpRestart("):source.index("NDIS_STATUS KvpOidRequest(")]
remove = source[source.index("VOID KvpDevicePnpEvent("):source.index("VOID KvpShutdown(")]
shutdown = source[source.index("VOID KvpShutdown("):]
assert init.index("KvpSetAdapterAttributes(") < init.index("KvpLinkOwnerTrialInitialize(") < init.index("KvpInstancePublishWithIdentity(")
assert init.index("KvpLinkOwnerTrialInitialize(") < init.index("KvpLinkOwnerTrialSetLeaseObserver(") < init.index("KvpInstancePublishWithIdentity(")
assert "KvpLinkOwnerTrialSetLeaseObserver(&adapter->trial_link_owner,KvpDriverTrialLeasePoll,adapter)" in init
assert "if (adapter->trial_link_initialized) KvpLinkOwnerTrialDestroy(" in init
assert halt.index("KvpInstanceWithdrawAndDrain(") < halt.index("KvpLinkOwnerTrialDestroy(") < halt.index("KvpResourcesDestroy(")
assert halt.index("KvpLinkOwnerTrialStop(") < halt.index("KvpDrainSends(")
assert "KvpLinkOwnerTrialBeginPause(&adapter->trial_link_owner" in pause
assert "KvpLinkOwnerTrialResume(&adapter->trial_link_owner)" in restart
assert "KvpLinkOwnerTrialRemove(&adapter->trial_link_owner)" in remove
assert shutdown.index("if (action == NdisShutdownBugCheck) return;") < shutdown.index("KvpLinkOwnerTrialStop(&adapter->trial_link_owner)") < shutdown.index("KvpLinkAdmissionInvalidate(&adapter->link_admission)")
assert shutdown.index("KvpLinkOwnerTrialStop(&adapter->trial_link_owner)") < shutdown.index("KvpDataCandidateStopByInstance(&adapter->instance_entry)")
assert "KvpLinkOwnerTrialAdmit(" not in source
assert "ndis_link_owner_trial_lab.c\" Condition=\"'$(KvpLabRealDataTrial)' == 'true'\"" in project
print("LAB_ONLY: raccordement source Init/Pause/Restart/Remove/Halt ; admission sans appelant")
