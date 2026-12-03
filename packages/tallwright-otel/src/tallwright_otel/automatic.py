# SPDX-License-Identifier: Apache-2.0
"""Turned on by ``tallwright_cloud.init()``: the tracer provider records its GenAI spans, LiveKit's included.

The established shape (Sentry's and Datadog's OpenTelemetry support): the SDK's ``init`` adds its span
processor to the tracer provider the application uses, and the application keeps no line of its own.

- The provider set globally (``opentelemetry.trace``) gets the processor, now or whenever one is set later.
- LiveKit Agents traces through a provider of its own (``livekit.agents.telemetry.tracer``), set with
  LiveKit's ``set_tracer_provider``. The one it holds gets the processor, and so does every one set later.
  Where it holds none of the SDK's yet, a provider is made and given to LiveKit, as its documentation asks
  (``README.md``, LiveKit Agents); one the application set already is never replaced.
- A provider whose sampler can drop a span is left alone and said in the log: a dropped span is an action
  recorded nowhere (:func:`install`).
- Nothing is imported for it: ``init()`` turns this on when the program imports OpenTelemetry's SDK, and LiveKit's
  telemetry is watched where the program imports it (``tallwright_cloud.imports``).
"""

from __future__ import annotations

import functools
import logging
from typing import Any

from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.sampling import ALWAYS_ON
from tallwright_cloud import imports

from .processor import install

LOG = logging.getLogger("tallwright_otel")
_MARK = "__tallwright_auto__"
#: LiveKit Agents' telemetry, where its tracer and its ``set_tracer_provider`` are.
LIVEKIT = "livekit.agents.telemetry"


def _adopt(provider: object, client: Any) -> None:
    """Add the processor to ``provider`` if it is the SDK's and samples everything; once, by :func:`install`'s rule:
    a provider that has one already, from here or from an ``install`` by hand, keeps that one."""
    if not isinstance(provider, TracerProvider):
        return
    if provider.sampler is not ALWAYS_ON:
        LOG.warning(
            "the tracer provider samples with %s, which can drop a span, so its spans are not recorded: "
            "build it with sampler=ALWAYS_ON and sample in your collector",
            provider.sampler.get_description(),
        )
        return
    install(provider, client)


def _watched(module: Any, client: Any) -> None:
    """``module.set_tracer_provider`` hands every provider it is given to :func:`_adopt` as well."""
    original = module.set_tracer_provider
    if getattr(original, _MARK, False):
        return

    @functools.wraps(original)
    def set_tracer_provider(provider: Any, *args: Any, **kwargs: Any) -> Any:
        done = original(provider, *args, **kwargs)
        _adopt(provider, client)
        return done

    setattr(set_tracer_provider, _MARK, True)
    module.set_tracer_provider = set_tracer_provider


def auto(client: Any) -> None:
    """GenAI spans from now on are recorded into ``client`` (``tallwright_cloud.recorder``).

    LiveKit's telemetry is turned on now if the program imported it, else when it does: it is never imported here.
    """
    _adopt(trace.get_tracer_provider(), client)
    _watched(trace, client)
    imports.when_imported(LIVEKIT, lambda telemetry: _livekit(telemetry, client))


def _livekit(telemetry: Any, client: Any) -> None:
    _watched(telemetry, client)
    held = getattr(getattr(telemetry, "tracer", None), "_tracer_provider", None)
    if isinstance(held, TracerProvider):
        _adopt(held, client)
        return
    # LiveKit with no provider of the SDK's yet: one that records, given to LiveKit as its documentation asks.
    telemetry.set_tracer_provider(TracerProvider(sampler=ALWAYS_ON))
