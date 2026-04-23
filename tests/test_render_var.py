"""Unit tests for the Jinja-subset renderer in kubespray_meta."""

from __future__ import annotations

import pytest

from kubespray_preflight.kubespray_meta import render_var


@pytest.mark.parametrize(
    "template, ctx, expected",
    [
        # simple substitution
        ("{{ foo }}", {"foo": "bar"}, "bar"),
        ("hello {{ name }}!", {"name": "world"}, "hello world!"),
        # nested substitution
        (
            "{{ base }}/etcd",
            {"base": "{{ registry }}", "registry": "registry.k8s.io"},
            "registry.k8s.io/etcd",
        ),
        # default filter — string literal
        ("{{ foo | default('fallback') }}", {}, "fallback"),
        ("{{ foo | default('fallback') }}", {"foo": "real"}, "real"),
        # default filter — empty string falls back
        ("{{ foo | default('fb') }}", {"foo": ""}, "fb"),
        # default filter — var fallback
        ("{{ a | default(b) }}", {"b": "fromB"}, "fromB"),
        ("{{ a | default(b) }}", {"a": "fromA", "b": "fromB"}, "fromA"),
        # default filter — bool / int literal
        ("{{ flag | default(false) }}", {}, "false"),
        ("{{ count | default(3) }}", {}, "3"),
        # tilde concatenation
        ("{{ a ~ b }}", {"a": "hello", "b": "world"}, "helloworld"),
        ("{{ a ~ '_suffix' }}", {"a": "prefix"}, "prefix_suffix"),
        ("{{ 'pre_' ~ b }}", {"b": "tail"}, "pre_tail"),
        # simple pass-through filter (we extract var, ignore filter)
        ("{{ ver | upper }}", {"ver": "v1.29"}, "v1.29"),
        # undefined var — keep original token
        ("{{ undefined_var }}", {}, "{{ undefined_var }}"),
        # no jinja at all
        ("plain text", {}, "plain text"),
        # URL assembly like kubespray download role
        (
            "https://dl.k8s.io/release/{{ kube_version }}/bin/linux/amd64/kubeadm",
            {"kube_version": "v1.29.5"},
            "https://dl.k8s.io/release/v1.29.5/bin/linux/amd64/kubeadm",
        ),
    ],
)
def test_render_var(template: str, ctx: dict, expected: str) -> None:
    assert render_var(template, ctx) == expected
