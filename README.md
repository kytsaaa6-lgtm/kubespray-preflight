# kubespray-preflight

> **실제 설치 없이** 커스텀 오프라인 kubespray 의 잠재 이슈를 잡아내는 정적 분석 + 런타임 인프라 검증 + dry-run 도구.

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
| HAProxy VIP / control-plane backend TCP 연결 안 됨 | ⏱ 시간 |
| Nexus APT 미러 패키지 누락 (haproxy, keepalived 등) | ⏱ 시간 |
| Nexus Helm 저장소 차트 누락 (istio, velero 등) | ⏱⏱ 시간 |
| MinIO 연결 실패 / 크리덴셜 오류 | ⏱ 시간 |
| Viola API 콜백 엔드포인트 응답 없음 | ⏱ 시간 |
| 노드 CPU/메모리/디스크 부족 | ⏱⏱ 시간 |
| 노드 NTP 오차 과다 (etcd 클러스터 형성 실패 원인) | ⏱⏱⏱ 시간 |
| 노드 hostname/DNS 해석 불가 (kubeadm join 실패 원인) | ⏱⏱ 시간 |
| 커널 모듈 / BPF 미지원 (Cilium 사용 시) | ⏱⏱ 시간 |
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

### 정적 분석 (외부 연결 없음)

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
| `custom_diff` | upstream kubespray 대비 변경 파일 / 위험 영역 (control-plane/etcd/network_plugin) | git, (선택) 인터넷 |
| `viola_helm` | viola-packaging 의 `kubernetes-apps/viola_helm` role 검증 (chart_ref ↔ helm/ 폴더, render/copy 루프 동기화, 템플릿 존재, 필수 런타임 변수, cluster.yml wireup) | 없음 |

### 오프라인 미러 HTTP 체크

| 이름 | 무엇을 검증하나 | 외부 의존 |
|---|---|---|
| `offline_images` | 사설 레지스트리에 모든 이미지가 있는지 (`HEAD /v2/.../manifests/<tag>`, 병렬 처리) | 사설 레지스트리 도달성 |
| `offline_files` | 사설 파일 미러에 모든 다운로드 URL/차트/repo 가 있는지 (`HEAD`, 병렬 처리) | 미러 도달성 |

### 런타임 인프라 연결 체크 (Kubespray Phase 순)

섹션이 없으면 자동 skip 됩니다. CI 환경에서는 필요 섹션만 활성화하세요.

| 이름 | 무엇을 검증하나 | 외부 의존 |
|---|---|---|
| `haproxy_network` | HAProxy VIP / control-plane backend TCP 연결성. VIP·backends 는 inventory 에서 자동 추출 | TCP |
| `apt_mirror` | Nexus APT 미러 접근성 + haproxy/keepalived/socat/curl 패키지 존재 확인. URL 은 `ubuntu_repo` 에서 자동 추출 | HTTP |
| `node_preflight` | SSH → OS 버전·CPU·메모리·NTP 동기화·hostname DNS·디스크·포트 충돌·커널 모듈·BPF·Python3 (10가지). 노드 목록·SSH 크리덴셜은 inventory 에서 자동 추출 | SSH |
| `helm_charts` | Nexus Helm index.yaml 파싱 → 필수 차트 존재 확인. URL 은 `helm_repo_url`, 차트 목록은 `viola_helm/tasks/main.yml` 에서 자동 추출 | HTTP |
| `minio` | MinIO health + AWS SigV4 인증 + 버킷 존재 확인. URL·크리덴셜은 `minio_url`/`minio_accessKey`/`minio_secretKey` 에서 자동 추출 | HTTP (S3 API) |
| `viola_api` | Viola API 콜백 엔드포인트 헬스 체크. URL 은 `viola_api_service_host` 에서 자동 추출 | HTTP |

### (선택) 노드 dry-run

| 이름 | 무엇을 검증하나 | 외부 의존 |
|---|---|---|
| `target_os` | 노드 OS 사전조건: swap/SELinux/ip_forward/br_netfilter/디스크/firewalld | SSH 자격증명 |
| `dryrun` | `ansible-playbook --check --diff` (--dry-run 플래그로 활성화) | SSH + Ansible |

## viola-packaging 워크플로

`viola-packaging` 레포는 OpenStack 위에 만들어진 인프라에 kubespray 를
실행해 Kubernetes 를 깔고, 그 위에 자체 `kubernetes-apps/viola_helm` role
이 istio / kiali / fluxcd / velero / vpa / viola-biz-monitoring 등을
배포합니다. 이 도구는 그 패치된 트리를 **실제 설치 없이** 검증하는 데
최적화돼 있습니다.

### 환경 프리체크 (로컬 — 인프라 생성 후)

OpenStack 인프라가 이미 뜬 상태에서 로컬 맥으로 진단하는 방법입니다.
로컬과 인프라 간 네트워크가 통하면 됩니다 (VPN 또는 동일 네트워크).

```bash
# 1) kubespray-preflight 예제 파일을 viola-packaging 레포로 복사 (커밋하지 말 것)
cp /path/to/kubespray-preflight/examples/viola-packaging-local.yaml \
   /path/to/viola-packaging/kspf-local.yaml
```

`kspf-local.yaml` 을 열어 아래 항목을 실제 환경 값으로 채웁니다:

| 항목 | 설명 |
|---|---|
| `haproxy_network.vip` | HAProxy VIP (e.g. `10.255.42.100`) |
| `node_preflight.ssh_key` | OpenStack VM 접속용 SSH 키 경로 |
| `minio.url / access_key / secret_key` | MinIO 접속 정보 |
| `group_vars/inventory.ini` 노드 IP | 대상 OpenStack 노드 IP 로 업데이트 |

```bash
# 2) 진단 실행
kspf diagnose kubespray/2.29.0/999_kubespray \
    --config kspf-local.yaml \
    --md-out /tmp/preflight-report.md

# 개별 체크만 실행 (빠른 확인)
kspf diagnose kubespray/2.29.0/999_kubespray \
    --config kspf-local.yaml \
    --only node_preflight          # 노드 SSH 점검만
    
kspf diagnose kubespray/2.29.0/999_kubespray \
    --config kspf-local.yaml \
    --only haproxy_network,minio,helm_charts,apt_mirror   # 인프라 체크만
```

> **참고**: `apt_mirror` 와 `helm_charts` 체크는 `group_vars/all/offline.yml` 의
> `ubuntu_repo` / `helm_repo_url` 에서 URL 을 자동 추출합니다. 별도 설정 불필요.

> **참고**: `kspf-local.yaml` 은 `.gitignore` 에 등록되어 실수로 커밋되지 않습니다.

### 자동화 / CI (코드 품질 체크만)

인프라 없이 코드 변경 검증만 할 때는 예제 설정을 그대로 사용합니다:

```bash
cp examples/viola-packaging.yaml kspf-viola.yaml
# 필요한 섹션 주석 해제 + 값 설정

kspf diagnose /path/to/viola-packaging/kubespray/2.29.0/999_kubespray \
    --config kspf-viola.yaml \
    --md-out report.md \
    --fail-on error
```

**정적 분석** (`viola_helm` 체크):
* render 루프 ↔ copy 루프 동기화 오류 → ERROR
* `chart_ref: viola-helm/<x>` ↔ `helm/<x>/Chart.yaml` 존재 여부 → ERROR
* `values_files:` 경로 ↔ copy 루프 매핑 → ERROR
* 필수 런타임 변수 (`helm_repo_url`, `harbor_url`, `minio_*`, `stack_name`, …) 미정의 → ERROR
* `playbooks/cluster.yml` role 와이어업 → ERROR

**런타임 인프라 체크** (config 에서 섹션 활성화 시):
* `haproxy_network` — HAProxy VIP / backend TCP 연결성
* `apt_mirror` — Nexus APT 미러에 haproxy/keepalived 등 패키지 존재
* `node_preflight` — SSH 로 전체 노드 10가지 사전 점검 (NTP/DNS/CPU·메모리/디스크/포트/커널/BPF/Python3)
* `helm_charts` — Nexus Helm 저장소에 istio/velero/kiali 등 차트 존재
* `minio` — MinIO 연결·인증·버킷 존재
* `viola_api` — Viola API 콜백 엔드포인트 응답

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
* **노드 변경 없음**: `node_preflight` / `target_os` / `dryrun` 모두 변경하지 않습니다 (읽기 전용 명령 또는 `--check` 모드 사용).
* **kubespray 디렉터리 변경 없음**: 모든 파싱은 read-only.
* **글로벌 시간 예산**: `offline_images` / `offline_files` / `node_preflight` 는 `budget_seconds` 안에 끝내고, 응답 없는 미러·노드로 인한 hang 을 방지합니다.
* **병렬 동시성 제한**: `concurrency` 로 미러/노드에 과도한 부하를 주지 않습니다.

## 운영 흐름

```
패치 → 커밋 → kspf diagnose --config ci.yaml --fail-on error --strict-config
       → 통과 시 실 배포
```

## 개발 / 테스트

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

pytest                      # 73개 테스트 (커버리지 --cov=kubespray_preflight)
pip install ruff
ruff check kubespray_preflight tests
ruff format --check kubespray_preflight tests
```

GitHub Actions(`.github/workflows/ci.yml`)가 push/PR 마다 Python 3.9~3.12 매트릭스로
`pytest --cov` 를 돌리고, 별도 lint 잡이 `ruff check` + `ruff format --check` 를 검증합니다.
외부 인프라(레지스트리·미러·SSH·git)가 없는 CI 환경에서는 해당 체크들이 자동으로 skip 되므로,
테스트는 네트워크 없이 결정론적으로 통과합니다.

## 한계

* `variables` 체크는 휴리스틱입니다. role include / dynamic vars_files / 복잡한 Jinja 표현은 100% 다루지 못합니다.
* `version_matrix` 의 호환 표는 새 kube minor 가 나오면 업데이트가 필요합니다.
* `containerd_mirrors` 는 `containerd_registries_mirrors` 의 `prefix` 매칭만 봅니다 — 정규식/host 패턴이 더 복잡한 경우 추가 검증 필요.
* netplan 템플릿은 Jinja 를 stub 으로 치환해 검사하므로, Jinja 결과에 따라 동적으로 달라지는 정합성은 dry-run 에서 봐야 합니다.
