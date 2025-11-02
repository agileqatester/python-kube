from kube_linter.checks import run_all_checks

DEPLOY_BAD = {
    "apiVersion": "apps/v1",
    "kind": "Deployment",
    "metadata": {"name": "api"},
    "spec": {
        "template": {
            "spec": {
                "containers": [
                    {
                        "name": "api",
                        "image": "org/api:latest",
                        "resources": {"requests": {"cpu": "100m"}, "limits": {"memory": "256Mi"}},
                    }
                ]
            }
        }
    },
}

DEPLOY_GOOD = {
    "apiVersion": "apps/v1",
    "kind": "Deployment",
    "metadata": {"name": "api"},
    "spec": {
        "template": {
            "spec": {
                "securityContext": {"runAsNonRoot": True},
                "containers": [
                    {
                        "name": "api",
                        "image": "org/api:1.2.3",
                        "resources": {
                            "requests": {"cpu": "100m", "memory": "128Mi"},
                            "limits": {"cpu": "500m", "memory": "256Mi"},
                        },
                        "livenessProbe": {"httpGet": {"path": "/", "port": 8080}},
                        "readinessProbe": {"httpGet": {"path": "/", "port": 8080}},
                        "securityContext": {"runAsNonRoot": True},
                    }
                ],
            }
        }
    },
}


def test_bad_deploy_finds_issues():
    findings = run_all_checks(DEPLOY_BAD, file="x.yaml", doc_index=0)
    rules = {f["rule"] for f in findings}
    assert "IMAGE_TAG_LATEST" in rules
    assert "RUN_AS_NON_ROOT" in rules
    assert "LIVENESS_PROBE_MISSING" in rules
    assert "READINESS_PROBE_MISSING" in rules
    assert any(f["rule"] == "RESOURCES_MISSING" for f in findings)


def test_good_deploy_is_clean():
    findings = run_all_checks(DEPLOY_GOOD, file="x.yaml", doc_index=0)
    assert findings == []