from lume_fabrica.policy import check_branch_write, check_destructive_action


def test_main_is_always_protected():
    result = check_branch_write("main", explicitly_authorized=True)
    assert not result.allowed


def test_dev_requires_explicit_authorization():
    assert not check_branch_write("dev/fabrica-core").allowed
    assert check_branch_write("dev/fabrica-core", explicitly_authorized=True).allowed


def test_play_branch_is_protected():
    assert not check_branch_write("play/release", explicitly_authorized=True).allowed


def test_destructive_action_requires_authorization():
    assert not check_destructive_action().allowed
    assert check_destructive_action(explicitly_authorized=True).allowed
