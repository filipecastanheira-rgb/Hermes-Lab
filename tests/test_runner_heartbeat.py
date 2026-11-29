"""The PURPLE main loop sleeps a usable interval, reads it on every turn, and says when the configured one is not usable."""
import time as _time
import types

import pytest

from hermes.purple import purple_runner

PADRAO = 5


class StopLoop(Exception):
    pass


class FakeConfig:
    def __init__(self, valores):
        self.valores = list(valores)
        self.chamadas = 0

    def obter(self, chave):
        if chave != "intervalo_heartbeat":
            return None
        i = min(self.chamadas, len(self.valores) - 1)
        self.chamadas += 1
        return self.valores[i]


class FakeLogger:
    def __init__(self):
        self.avisos = []
        self.erros = []

    def heartbeat(self, *a, **k):
        pass

    def info(self, *a, **k):
        pass

    def warn(self, mensagem, *a, **k):
        self.avisos.append(mensagem)

    warning = warn

    def error(self, mensagem, *a, **k):
        self.erros.append(mensagem)


class FakeMetrics:
    def incrementar(self, *a, **k):
        pass

    def registar_latencia(self, *a, **k):
        pass


class FakeHealth:
    def verificar(self):
        return {"ok": True}


class FakeWatchdog:
    def recuperar(self, estado):
        pass


def _correr(monkeypatch, valores, voltas):
    sonos = []

    def sleep(segundos):
        sonos.append(segundos)
        if len(sonos) >= voltas:
            raise StopLoop

    monkeypatch.setattr(purple_runner, "time", types.SimpleNamespace(time=_time.time, sleep=sleep))
    monkeypatch.setattr(purple_runner, "apply_retention", lambda: {})
    cls = next(v for v in vars(purple_runner).values()
               if isinstance(v, type) and v.__module__ == purple_runner.__name__
               and hasattr(v, "_loop_principal"))
    runner = cls.__new__(cls)
    runner.config = FakeConfig(valores)
    runner.logger = FakeLogger()
    runner.metrics = FakeMetrics()
    runner.health_check = FakeHealth()
    runner.watchdog = FakeWatchdog()
    runner._ultima_retencao = _time.time()
    runner._intervalo_retencao = 10 ** 9
    with pytest.raises(StopLoop):
        runner._loop_principal()
    return sonos, runner.logger


@pytest.mark.parametrize("valor", [-1, "x", True, 3601, 2.5, [1], 0, None])
def test_an_unusable_interval_never_reaches_sleep(monkeypatch, valor):
    sonos, _ = _correr(monkeypatch, [valor], voltas=2)

    assert sonos == [PADRAO, PADRAO]


@pytest.mark.parametrize("valor", [1, 5, 60, 3600])
def test_a_valid_interval_is_used(monkeypatch, valor):
    sonos, _ = _correr(monkeypatch, [valor], voltas=2)

    assert sonos == [valor, valor]


def test_the_interval_is_read_on_every_turn(monkeypatch):
    sonos, _ = _correr(monkeypatch, [3, 7], voltas=2)

    assert sonos == [3, 7]


@pytest.mark.parametrize("valor", [-1, "x", 0])
def test_an_unusable_interval_is_reported_once(monkeypatch, valor):
    _, logger = _correr(monkeypatch, [valor], voltas=3)

    assert len(logger.avisos) == 1
    assert "heartbeat" in logger.avisos[0].lower()


@pytest.mark.parametrize("valor", [5, None])
def test_a_usable_or_missing_interval_is_not_reported(monkeypatch, valor):
    _, logger = _correr(monkeypatch, [valor], voltas=3)

    assert logger.avisos == []
