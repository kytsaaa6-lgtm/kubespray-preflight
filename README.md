# kubespray-preflight

> **실제 설치 없이** 커스텀 오프라인 kubespray 의 잠재 이슈를 잡아내는 정적 분석 + dry-run 도구.

## 왜 만들었나

자주 패치되는 커스텀 오프라인 kubespray 를 매번 실 환경에 풀어서 검증하면 **수십 분~몇 시간**이 사라집니다.
이 도구는 그 검증의 90%를 **수 초~수 분** 안에 끝내기 위해 만들어졌습니다.

| 잡아내는 문제 | 시간 절약 |
|---|---|
| YAML / Ansible 구문 오류 | ⏱ 분 |
| group_vars 누락 / undefined 변수 | ⏱ 시간 |
| 오프라인 레지스트리에 빠진 이미지 / 파일 | ⏱⏱ 시간 |
| containerd registry mirror 매핑 누락 | ⏱⏱ 시간 |
| service/pod CIDR ↔ 노드 IP/VIP 충돌 | ⏱⏱ 시간 |
| http_proxy 설정 시 no_proxy 누락 (LB/노드/CIDR) | ⏱⏱ 시간 |
| HAProxy/nginx/external/VIP LB 모드별 변수·템플릿 | ⏱ 시간 |
| netplan 템플릿 IP/게이트웨이/MTU/충돌 | ⏱ 시간 |
| kube/etcd/containerd/CRI 버전 비호환 | ⏱⏱ 시간 |
| upstream 대비 커스텀 패치 영역 한눈에 보기 | 디버깅 단축 |
| (선택) 노드 OS 사전조건 (swap, SELinux, ip_forward, …) | ⏱ 시간 |
| (선택) `ansible-playbook --check` 진짜 dry-run | ⏱⏱ 시간 |

## 설치

```bash
git clone <this repo>
cd kubespray-preflight
pip install -e .

# 강력 권장 (정적 검사 품질 향상)
pip install ansible-core yamllint ansible-lint
```

## 사용

### 0) 빠른 미리보기

```bash
kspf show /path/to/kubespray --inventory inventory/mycluster
```

### 1) 미러 동기화 스크립트와 연동

```bash
kspf list-images /path/to/kubespray --inventory inventory/mycluster | \
    xargs -I{} skopeo copy docker://{} docker://registry.internal/{}

kspf list-urls /path/to/kubespray --inventory inventory/mycluster | \
    xargs -n1 -P8 ./mirror-fetch.sh
```

`--json` 으로 JSON 출력도 가능합니다.

### 2) 풀 진단

```bash
cp examples/config.example.yaml config.yaml
# 수정...

kspf diagnose /path/to/kubespray \
    --config config.yaml \
    --inventory inventory/mycluster \
    --md-out report.md \
    --json-out report.json
```

### 3) CI 게이팅

```bash
kspf diagnose /path/to/kubespray \
    --config ci.yaml \
    --fail-on error \
    --strict-config \
    --quiet
```

`--strict-config` 는 설정 파일 오타가 발견되면 즉시 exit 2.
`--quiet` 는 콘솔에 warn 이상만 출력 (JSON/MD 리포트는 모든 finding 포함).

### 4) 정말 dry-run 까지

```bash
kspf diagnose /path/to/kubespray --config config.yaml --dry-run --dry-run-limit kube_control_plane[0]
```

`ansible-playbook --check --diff` 를 실행합니다. 노드에 SSH 로 붙되 변경은 만들지 않습니다.

### 5) 일부 체크만

```bash
kspf diagnose /path/to/kubespray --config config.yaml --only inventory,offline_images
```

## 등록된 체크

| 이름 | 무엇을 검증하나 | 외부 의존 |
|---|---|---|
| `inventory` | 필수 그룹 / 호스트 중복 / 짝수 etcd / RFC 1123 호스트명 / VIP↔호스트 IP 충돌 | 없음 |
| `ansible_static` | yamllint, `ansible-playbook --syntax-check`, ansible-lint | 각 도구 (있으면 자동 사용) |
| `variables` | role 의 `{{ var }}` 중 정의 안 된 것 (set_fact / vars / register / vars_files 정확 추출) | 없음 |
| `version_matrix` | kube ↔ etcd ↔ containerd 호환 윈도 | 없음 |
| `runtime` | `container_manager` ↔ `cri_socket` ↔ kubelet cgroup driver 일관성 | 없음 |
| `loadbalancer` | API-server LB 모드 감지 (HAProxy/nginx/external/VIP) + 모드별 필수 변수·템플릿·VIP 충돌 | 없음 |
| `netplan` | netplan 템플릿(`*.yaml.j2`, `*netplan*`) 자동 탐지 + Jinja stub 후 YAML 검증 + IP/게이트웨이/MTU/호스트 충돌 | 없음 |
| `network_cidr` | service/pod CIDR 끼리·노드 IP·VIP·LB IP 충돌, `kube_network_node_prefix` 정합성 | 없음 |
| `proxy` | `http_proxy` 설정 시 `no_proxy` 가 노드/VIP/도메인/CIDR/localhost 를 모두 커버하는지 | 없음 |
| `containerd_mirrors` | 모든 이미지 호스트가 `containerd_registries[_mirrors]` 매핑에 있는지 | 없음 |
| `offline_images` | 사설 레지스트리에 모든 이미지가 있는지 (`HEAD /v2/.../manifests/<tag>`, 병렬 처리) | 사설 레지스트리 도달성 |
| `offline_files` | 사설 파일 미러에 모든 다운로드 URL/차트/repo 가 있는지 (`HEAD`, 병렬 처리) | 미러 도달성 |
| `custom_diff` | upstream kubespray 대비 변경 파일 / 위험 영역 (control-plane/etcd/network_plugin) | git, (선택) 인터넷 |
| `target_os` | 노드 OS 사전조건: swap/SELinux/ip_forward/br_netfilter/디스크/firewalld | SSH 자격증명 |
| `viola_helm` | viola-packaging 의 `kubernetes-apps/viola_helm` role 검증 (chart_ref ↔ helm/ 폴더, render/copy 루프 동기화, 템플릿 존재, 필수 런타임 변수, cluster.yml wireup) | 없음 |

## viola-packaging 워크플로

`viola-packaging` 레포는 OpenStack 위에 만들어진 인프라에 kubespray 를
실행해 Kubernetes 를 깔고, 그 위에 자체 `kubernetes-apps/viola_helm` role
이 istio / kiali / fluxcd / velero / vpa / viola-biz-monitoring 등을
배포합니다. 이 도구는 그 패치된 트리를 **실제 설치 없이** 검증하는 데
최적화돼 있습니다.

```bash
cp examples/viola-packaging.yaml kspf-viola.yaml
# 필요 시 packaging_root / runtime_provided 등을 환경에 맞게 수정

kspf diagnose /path/to/viola-packaging/kubespray/2.29.0/999_kubespray \
    --config kspf-viola.yaml \
    --md-out report.md \
    --fail-on error
```

`viola_helm` 체크가 자동으로 다음을 잡아냅니다:

* `roles/kubernetes-apps/viola_helm/tasks/main.yml` 의 **render 루프 ↔ copy 루프**
  가 어긋나면 (template 만 만들고 control-plane 으로 복사 안 됨, 또는 그 반대)
  → 즉시 ERROR. AGENTS.md 의 "values-*.yaml.j2 추가 시 양쪽 루프 동기화" 규칙.
* `chart_ref: viola-helm/<x>` 가 가리키는 차트가 `viola-packaging/helm/<x>/Chart.yaml`
  에 실제로 존재하는지 — 오타나 helm 폴더 누락 시 ERROR.
* `values_files:` 경로가 copy 루프가 만들어 줄 파일과 일치하는지.
* 필수 런타임 변수(`helm_repo_url`, `harbor_url`, `minio_*`, `stack_name`, …)가
  group_vars 에 정의돼 있거나 `viola_helm.runtime_provided` 에 명시적으로
  외부 주입으로 선언돼 있는지.
* `playbooks/cluster.yml` 에 role 와이어업이 살아있는지.

기존 체크들도 그대로 동작합니다 — 특히 `containerd_mirrors`, `offline_images`,
`variables`, `version_matrix` 가 viola-packaging 의 오프라인 미러 (`10.255.42.176:5000`,
`10.255.42.176:8081/repository/viola-raw`) 와 함께 검증해 줍니다.

## CLI 명령

```
kspf list-checks
kspf list-images <kubespray>  [--inventory PATH] [--json]
kspf list-urls   <kubespray>  [--inventory PATH] [--json]
kspf show        <kubespray>  [--inventory PATH]
kspf diagnose    <kubespray>  [--config FILE] [--inventory PATH]
                              [--only check1,check2] [--skip ...]
                              [--dry-run] [--dry-run-limit HOST]
                              [--json-out FILE] [--md-out FILE]
                              [--fail-on warn|error|critical]
                              [--quiet] [--strict-config]
kspf --version
```

## 안전성

* **모든 외부 호출은 read-only**: 레지스트리는 `HEAD`, 미러는 `HEAD`, git 은 `fetch`/`diff`, SSH 는 정보 수집 명령만.
* **인터넷 미사용 가능**: 사설 미러만으로 동작. `custom_diff` 만 git remote 가 필요한데 그것도 옵션.
* **노드 변경 없음**: `target_os` 와 `dryrun` 모두 변경하지 않습니다 (`--check` 모드 사용).
* **kubespray 디렉터리 변경 없음**: 모든 파싱은 read-only.
* **글로벌 시간 예산**: `offline_images` / `offline_files` 는 `budget_seconds` (기본 120s) 안에 끝내고, 응답 없는 미러로 인한 hang 을 방지합니다.
* **병렬 동시성 제한**: `concurrency` (기본 8) 로 미러에 과도한 부하를 주지 않습니다.

## 운영 흐름

```
패치 → 커밋 → kspf diagnose --config ci.yaml --fail-on error --strict-config
       → 통과 시 실 배포
```

## 한계

* `variables` 체크는 휴리스틱입니다. role include / dynamic vars_files / 복잡한 Jinja 표현은 100% 다루지 못합니다.
* `version_matrix` 의 호환 표는 새 kube minor 가 나오면 업데이트가 필요합니다.
* `containerd_mirrors` 는 `containerd_registries_mirrors` 의 `prefix` 매칭만 봅니다 — 정규식/host 패턴이 더 복잡한 경우 추가 검증 필요.
* netplan 템플릿은 Jinja 를 stub 으로 치환해 검사하므로, Jinja 결과에 따라 동적으로 달라지는 정합성은 dry-run 에서 봐야 합니다.
