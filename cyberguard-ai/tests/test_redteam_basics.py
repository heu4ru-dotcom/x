import pytest
from redteam.orchestrator import Orchestrator, Campaign
from redteam.safety import SafetyController, global_kill


def test_campaign_lifecycle():
    orb = Orchestrator()
    camp = Campaign('test1')
    orb.schedule(camp)
    assert camp.status == 'queued'
    result = orb.run('test1')
    assert result is True
    assert camp.status == 'completed'


def test_kill_switch_abort():
    orb = Orchestrator()
    camp = Campaign('test2')
    orb.schedule(camp)
    SafetyController().trigger_kill()
    result = orb.run('test2')
    assert result is False
    assert camp.status == 'failed'
    global_kill.clear()


@pytest.fixture
def sandbox_manager():
    from redteam.sandbox import SandboxManager
    return SandboxManager(base_dir="./tmp_sandbox")


def test_sandbox_create_destroy(sandbox_manager):
    sid = sandbox_manager.create('foo')
    assert sid
    sandbox_manager.destroy(sid)


def test_scoring_helpers():
    from redteam.scoring import detection_rate, coverage
    assert detection_rate(5, 10) == 0.5
    assert detection_rate(0, 0) == 0.0
    assert coverage(['T1003','T1059'], ['T1003','T1059','T1078']) == pytest.approx(2/3)
