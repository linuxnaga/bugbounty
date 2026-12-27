import pytest

from bountyflow.scope import RuleSet, Scope, ScopeError, normalize_host


def make(domains=("example.com", "*.example.com"), cidrs=(), **deny):
    return Scope(RuleSet.build(domains=domains, cidrs=cidrs), RuleSet.build(**deny))


@pytest.mark.parametrize("target", [
    "example.com", "EXAMPLE.com.", "a.example.com", "a.b.example.com", "https://a.example.com:8443/x?y=1",
])
def test_allowed(target):
    assert make().check(target)


@pytest.mark.parametrize("target", [
    "", " ", "example.org", "evilexample.com", "example.com.evil.test", "example.com@evil.test",
    "https://example.com@evil.test/", "https://evil.test/?u=example.com", "https://evil.test#.example.com",
    "https://evil.test\\@a.example.com/", "https://evil.test\\.example.com", "a.example.com\n-u evil.test",
    "a.example.com/x", "-l.example.com", "ftp://example.com", "file:///etc/passwd", "https://", "http://[::1",
    "http://a.example.com:99999/", "*.example.com", "a..example.com", None, 5,
])
def test_refused(target):
    assert not make().check(target)


def test_exact_rule_does_not_cover_subdomains_and_wildcard_does_not_cover_apex():
    assert not make(["example.com"]).check("a.example.com")
    assert not make(["*.example.com"]).check("example.com")


def test_denylist_wins():
    scope = make(domains=["example.com", "*.example.com"])
    scope = Scope(scope.allow, RuleSet.build(domains=["legacy.example.com", "*.corp.example.com"]))
    assert not scope.check("legacy.example.com")
    assert not scope.check("LEGACY.example.com.")
    assert scope.check("x.legacy.example.com")
    assert not scope.check("https://x.corp.example.com/")


@pytest.mark.parametrize("url", ["/admin", "/ADMIN/x", "/%61dmin/", "/%2561dmin/", "/x/../admin/"])
def test_regex_exclusion_sees_encoded_paths(url):
    scope = make(regex=[r"/admin(?:/|$)"])
    assert not scope.check("https://a.example.com" + url)
    assert scope.check("https://a.example.com/administrivia")


def test_regex_applies_to_bare_hosts():
    assert not make(regex=[r"^dev[0-9]*\."]).check("DEV3.example.com")


def test_cidr_scope():
    scope = Scope(RuleSet.build(cidrs=["203.0.113.0/29", "2001:db8::/126"]), RuleSet.build(cidrs=["203.0.113.4/32"]))
    assert scope.check("203.0.113.1") and scope.check("http://203.0.113.1:8080/") and scope.check("[2001:db8::1]")
    assert scope.check("::ffff:203.0.113.1")
    assert not scope.check("203.0.113.4") and not scope.check("::ffff:203.0.113.4") and not scope.check("203.0.113.9")
    assert "203.0.113.4" not in scope.seed_hosts() and "203.0.113.1" in scope.seed_hosts()


@pytest.mark.parametrize("host", ["2130706433", "0x7f000001", "127.1", "0x7f.0.0.1", "0177.0.0.1", "1.2.3.4.5"])
def test_ambiguous_ip_spellings_are_refused(host):
    with pytest.raises(ScopeError):
        normalize_host(host)


@pytest.mark.parametrize("rule", ["*", "*.com", "com", "a.*.example.com", "https://example.com", "example.com/x", "10.0.0.1"])
def test_bad_domain_rules(rule):
    with pytest.raises(ScopeError):
        RuleSet.build(domains=[rule])


@pytest.mark.parametrize("expr", [r"(?!x)y", r"(?<=a)b", r"(a)\1", r"(?P<n>a)(?P=n)", r"a++", "(", ""])
def test_regex_the_crawler_cannot_enforce_is_rejected(expr):
    with pytest.raises(ScopeError):
        RuleSet.build(regex=[expr])


def test_empty_and_oversized_scopes():
    with pytest.raises(ScopeError):
        Scope(RuleSet.build())
    with pytest.raises(ScopeError):
        Scope(RuleSet.build(cidrs=["10.0.0.0/8"])).seed_hosts()


@pytest.mark.parametrize("addresses, ok", [
    (["93.184.216.34"], True), ([], False), (["127.0.0.1"], False), (["169.254.169.254"], False),
    (["93.184.216.34", "10.0.0.5"], False), (["198.51.100.7"], False), (["::ffff:10.0.0.1"], False),
])
def test_resolved_addresses(addresses, ok):
    scope = make(cidrs=["8.8.8.0/24"])
    scope = Scope(scope.allow, RuleSet.build(cidrs=["198.51.100.0/24"]))
    assert bool(scope.check_resolved("a.example.com", lambda _: addresses)) is ok
