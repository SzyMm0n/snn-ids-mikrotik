from snn_ids.intsim import IntSNN, lif_step


def test_lif_step_by_hand():
    W, b = [[3, -2]], [1]
    v, s = lif_step([10], W, b, 2, 20, [2, 1])     # 10 - 2 + 6 - 2 + 1 = 13
    assert (v, s) == ([13], [0])
    v, s = lif_step([13], W, b, 2, 20, [4, 0])     # 13 - 3 + 12 + 1 = 23 -> spike, reset
    assert (v, s) == ([0], [1])
    v, s = lif_step([5], W, [0], 2, 20, [0, 9])    # 5 - 1 - 18 < 0 -> clamp 0
    assert (v, s) == ([0], [0])


def _tiny(m=2, n=3, cd=2):
    return {"scaling": {"shifts": [0], "caps": [10]},
            "hidden": {"W": [[10]], "b": [0], "k": 1, "theta": 10},
            "output": {"W": [[10]], "b": [0], "k": 1, "theta": 10},
            "decision": {"m": m, "n": n, "cooldown_steps": cd}}


def test_decision_m_of_n_and_cooldown():
    sim = IntSNN(_tiny())
    alerts = [sim.step([x]).alerts[0] for x in [1, 1, 1, 1, 1, 1, 0, 0, 0, 0]]
    # spikes every step from t=0: alert at t=1 (2 of 3), cooldown 2 -> next at t=3, t=5
    assert alerts == [0, 1, 0, 1, 0, 1, 0, 0, 0, 0]
