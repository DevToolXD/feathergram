# 페더그램 (Feathergram) 설계 문서 v0.1

작성일 2026-12-12 · 상태: 초안 (구현 전 검토용)

## 1. 한 줄 요약

페더그램은 **HackerOne 버그바운티 전용** 독립 실행형 도구다. Feather 2.2.0 의 안전 설계(사용자 직접 동의, 코드로 강제되는 Guard, 감사 로그, 발견 원장, 제출 초안)를 그대로 계승하고, 오픈소스 정찰·점검 도구와 AI 해킹 에이전트들의 좋은 아이디어를 합친다. 처음 실행할 때 사용자가 쓸 AI(Claude, Gemini, GPT, 로컬 모델)를 고르며, Claude Code 플러그인이 없어도 단독으로 돈다. 원하면 MCP 서버로 Claude Code·Gemini CLI·Codex 안에서도 쓸 수 있다.

핵심 원칙: **AI 는 제안하고, Guard 가 결정한다.** AI 가 무엇을 말하든, 대상 페이지에 무엇이 쓰여 있든(프롬프트 인젝션), 스코프 밖 요청·위험한 요청은 코드에서 막힌다.

## 2. 무엇을 계승하고 무엇을 바꾸나

| Feather 2.2.0 | 페더그램 |
|---|---|
| Claude Code 플러그인 (MCP + 훅 + 스킬) | 독립 CLI/TUI 가 본체, MCP 서버 모드는 선택 |
| Claude 전용 | AI 공급자 추상화: Claude · Gemini · OpenAI · Ollama/llama.cpp/vLLM(로컬) · OpenAI 호환 엔드포인트 |
| 소스 없는 Rust 바이너리 | 새로 작성하는 오픈소스 Rust 워크스페이스 (기존 바이너리는 실행·역공학하지 않고 설계만 참고) |
| 동의: 훅이 `페더 버그바운티확인 <지문>` 입력 감지 | 동의: 사람이 터미널(TTY)에서 직접 입력, 스코프 지문에 묶어 서명 저장 |
| 규칙 기반 hunt | 결정적 점검 엔진 + AI 계획·분류·리포트 작성 |
| 여러 플랫폼 스코프 | 1차 목표는 HackerOne. 플랫폼 어댑터 구조로 나머지는 나중에 |

## 3. 언어 선택: Rust

| 기준 | Rust | Go | Python / TS |
|---|---|---|---|
| 단일 바이너리 배포 (Windows 포함) | 좋음 | 좋음 | 나쁨 (런타임·의존성 필요) |
| Guard 같은 안전 핵심부의 신뢰성 | 가장 좋음 (타입으로 "Guard 를 거친 요청"만 표현 가능) | 좋음 | 같은 프로세스에서 몽키패치로 우회 가능 |
| 정찰 생태계 | 직접 구현 필요 | ProjectDiscovery 라이브러리 바로 사용 | 많음 |
| LLM 다중 공급자 | `genai`, `rig` 크레이트 | 보통 | LiteLLM 등 가장 풍부 |
| Feather 와의 연속성 | 같음 | 다름 | 다름 |

**결정: Rust.** 이유는 세 가지다.

1. 이 도구의 가치는 "안전하게 강제된다"는 데 있다. Rust 에서는 대상에 나가는 HTTP 클라이언트를 Guard 모듈 안에 숨기고, 밖에서는 `GuardedRequest` 타입으로만 요청을 만들 수 있게 해서 **우회 경로 자체를 컴파일 단계에서 없앨 수 있다.**
2. Feather 사용자가 이미 익숙한 "설치 없는 단일 실행 파일" 경험을 유지한다.
3. Go 의 장점인 ProjectDiscovery 라이브러리는 각자 네트워크를 직접 쓰기 때문에, 그대로 넣으면 Guard 를 거치지 않는 요청이 생긴다. 그래서 어차피 **엔진은 직접, 데이터와 형식은 빌려 오는** 방식이 맞고, 그렇다면 Go 의 이점이 줄어든다.

포기하는 것: Python 생태계(LiteLLM, Strix 등)의 빠른 실험 속도. 대신 LLM 호출은 `genai` 크레이트로 충분히 다양한 공급자를 커버한다.

## 4. 전체 구조

```
 사용자 (CLI / TUI)          외부 AI 클라이언트 (Claude Code, Gemini CLI, Codex)
        │                                │  MCP (stdio)
        ▼                                ▼
 ┌──────────────── fg-app (명령·세션 관리) ────────────────┐
 │  fg-agent  ◄──►  fg-llm (공급자 추상화)                 │
 │     │  타입이 정해진 도구 호출만 가능                    │
 │     ▼                                                    │
 │  fg-recon / fg-checks (정찰·점검, 결정적 코드)           │
 │     │  모든 대상 요청은 GuardedRequest 로만             │
 │     ▼                                                    │
 │  ╔═══════════ fg-guard (안전 경계) ═══════════╗          │
 │  ║ 동의 확인 → 스코프 → 메서드 → 정책 → 속도 ║──► 대상  │
 │  ║ → 예산 → STOP → 식별 헤더 → 감사 로그      ║          │
 │  ╚════════════════════════════════════════════╝          │
 │  fg-scope · fg-consent · fg-audit · fg-ledger · fg-report│
 └──────────────────────────────────────────────────────────┘
 수동 출처 (CT 로그, 웹 아카이브, HackerOne API) 는 별도 PassiveClient: 대상에 접속하지 않음
```

두 종류의 네트워크 클라이언트만 존재한다.

- **GuardedClient**: 대상(스코프 자산)에 나가는 유일한 경로. `fg-guard` 밖에서는 생성 불가.
- **PassiveClient**: 고정된 제3자 호스트 허용 목록(crt.sh, web.archive.org, api.hackerone.com, GitHub raw 등)에만 접속. 대상 도메인으로 해석되는 주소는 거부.

## 5. 모듈 구성 (Cargo 워크스페이스)

```
feathergram/
  crates/
    fg-core      공통 타입: Program, Asset, Scope, Lead, Finding, Evidence
    fg-scope     스코프 가져오기 (H1 Hacker API, bounty-targets-data, 붙여넣기), 정책 파싱, 지문 계산
    fg-consent   동의 입력(TTY), 지문 바인딩, 동의 기록 서명
    fg-guard     요청 검사, GuardedClient, 속도 제한, 예산, STOP, 식별 헤더
    fg-audit     해시 체인 감사 로그 (append-only JSONL), 검증 명령
    fg-recon     서브도메인(수동), 생존 확인, 크롤링, JS 분석, 아카이브 URL
    fg-checks    템플릿 엔진(Nuclei 형식의 안전한 부분집합), 탈취 지문, 노출 파일, CORS, 비밀 정규식
    fg-llm       LlmProvider 트레이트, genai 어댑터, 토큰·비용 예산
    fg-agent     계획 → 실행 → 검증 루프, 작업 트리, 단서 우선순위
    fg-ledger    발견 원장 (SQLite), 실행 간 비교(🆕), H1 리포트 동기화
    fg-report    HackerOne 초안 (영어 본문 + 한국어 메모), CVSS, HTML 리포트
    fg-mcp       MCP 서버 모드 (rmcp 크레이트)
    fg-cli       명령줄 진입점 (clap), 초기 설정 마법사, TUI(ratatui, 2단계)
  templates/    점검 템플릿 (YAML)
  docs/
```

주요 명령 예시:

```
feathergram init                       # AI 공급자 선택, 키 저장, H1 사용자명
feathergram programs rank              # 보상 좋은 공개 프로그램 순위
feathergram scope h1:acme              # 스코프·정책 가져오기, 지문 출력
feathergram consent                    # 사람이 직접 동의 입력 (TTY 전용)
feathergram hunt                       # 정찰 + 점검 + AI 분류
feathergram leads | findings | report  # 단서, 발견, 제출 초안
feathergram ledger mark <id> duplicate # 원장 갱신
feathergram stop                       # 즉시 정지
feathergram audit verify               # 감사 로그 해시 체인 검증
feathergram mcp                        # MCP 서버 모드
```

## 6. AI 공급자 추상화

### 6.1 첫 실행 마법사

`feathergram init` (또는 첫 실행 시 자동):

1. 공급자 선택: Claude / Gemini / OpenAI(GPT) / 로컬(Ollama, llama.cpp, vLLM) / 기타 OpenAI 호환
2. 모델 선택 (공급자별 추천값 제시, 용도별로 "계획용 큰 모델 + 분류용 작은 모델" 두 개 지정 가능)
3. API 키 입력 → OS 키체인(`keyring` 크레이트)에 저장. 평문 설정 파일에 키를 쓰지 않는다. 환경 변수(`ANTHROPIC_API_KEY` 등)도 인식.
4. 연결 시험: 짧은 도구 호출 1회로 tool calling 지원 여부 확인
5. 비용 상한 설정 (실행당 토큰·금액 한도)

설정은 `~/.config/feathergram/config.toml`. `feathergram init --provider` 로 언제든 바꿀 수 있다.

### 6.2 인터페이스

```rust
#[async_trait]
pub trait LlmProvider: Send + Sync {
    fn id(&self) -> &str;
    fn capabilities(&self) -> Caps;            // tool_calling, json_mode, max_context
    async fn chat(&self, req: ChatRequest) -> Result<ChatResponse>;
}
```

- 기본 구현은 `genai` 크레이트 어댑터 하나로 Anthropic, Gemini, OpenAI, Ollama, Groq, DeepSeek 등 대부분을 커버한다. 특정 공급자 기능이 필요하면 전용 어댑터를 추가한다.
- tool calling 을 지원하지 않는 로컬 모델은 "JSON 응답 모드 + 스키마 검증"으로 대체한다.
- AI 에게는 **원시 HTTP 도구를 주지 않는다.** `check_exposure(asset_id)`, `fetch(url_id)` 처럼 타입이 정해진 도구만 주고, 인자는 이미 스코프에 등록된 자산 ID 로 받는다. 자유 형식 URL 은 Guard 검사를 다시 거친다.
- 대상 응답 본문은 AI 에 넘길 때 "신뢰할 수 없는 데이터" 블록으로 감싸고 길이를 제한한다. 그래도 인젝션이 성공할 수 있다고 가정하고, 안전은 전적으로 Guard 가 책임진다.

### 6.3 AI 없이도 동작

AI 가 없거나 비용 한도에 닿으면 결정적 엔진만으로 hunt 와 리포트(템플릿 기반)를 완료한다. AI 는 품질을 올리는 계층이지 필수 의존성이 아니다.

## 7. 빌려 오는 도구와 아이디어

라이선스를 지키기 위해 **코드 대신 형식·데이터·설계**를 빌려 오는 것이 기본이다. 데이터를 번들하는 경우 원 라이선스 고지를 포함한다.

### 스코프·플랫폼
| 출처 | 가져오는 것 | 이유 |
|---|---|---|
| HackerOne Hacker API (`/v1/hackers/programs/{handle}/structured_scopes`) | 공식 스코프, 보상 대상 여부, 최대 심각도, 내 리포트 목록 | 가장 정확한 1차 출처. 원장 자동 동기화 |
| arkadiyt/bounty-targets-data | 공개 프로그램 스코프 미러 | 토큰 없이 시작, 프로그램 순위 계산 |
| Feather 2.2.0 | 동의·지문·Guard·원장·초안 구조 전체 | 검증된 안전 설계 |

### 정찰 (엔진은 Rust 로 직접, 아이디어와 데이터는 차용)
| 출처 | 가져오는 것 |
|---|---|
| ProjectDiscovery subfinder | 수동 서브도메인 출처 목록과 API 키 설정 방식 (CT 로그 등 제3자 출처만, 대상 무접촉) |
| ProjectDiscovery httpx | 생존 확인·기술 스택·제목·상태 코드 수집 항목 설계 |
| ProjectDiscovery katana | JS 인지 크롤링 아이디어 (스코프·경로 제한을 Guard 가 강제) |
| gau / waybackurls | 웹 아카이브에서 과거 URL 수집 (제3자 출처, 대상 무접촉) |
| BishopFox jsluice / LinkFinder | JS 번들에서 엔드포인트·비밀·소스맵 추출 규칙 |

### 점검
| 출처 | 가져오는 것 |
|---|---|
| ProjectDiscovery nuclei-templates (MIT) | **Nuclei 템플릿 형식의 안전한 부분집합**: `http` 프로토콜, GET/HEAD 만, 본문·페이로드·퍼징·인터랙시 없는 템플릿만 로드. 로더가 위반 템플릿을 거부한다. 노출 파일·설정 오류·탈취 계열 템플릿을 재사용 가능 |
| EdOverflow can-i-take-over-xyz | 서브도메인 탈취 응답 지문 (등록 시도는 하지 않음) |
| gitleaks / trufflehog 규칙 | 비밀 패턴 정규식 (발견한 키를 사용·검증하지 않음) |

### AI 에이전트 설계
| 출처 | 가져오는 아이디어 | 버리는 것 |
|---|---|---|
| PentestGPT | 작업 트리(Pentesting Task Tree)로 장기 계획 유지, 계획·실행·요약 역할 분리 | 셸 직접 실행 |
| Strix | 검증 에이전트가 발견을 재현해야 보고 (오탐 감소) | 컨테이너 안 sudo·임의 도구 실행 |
| Shannon | "증명 없이는 보고 없음" 원칙, 공격 경로 연결 | 상태 변경·계정 생성 익스플로잇 |
| PentAGI | 에이전트 결정 추적(트레이스)과 관측 | 무거운 웹 UI·DB 스택 |
| HexStrike / Feather | MCP 로 도구 노출 | 150개 공격 도구 노출 |
| CAI | 에이전트 간 핸드오프, 가드레일 개념 | (아카이브된 프로젝트라 코드 의존 안 함) |

### 리포트
| 출처 | 가져오는 것 |
|---|---|
| HackerOne 리포트 양식 | Title · Weakness · Severity · Summary · Steps To Reproduce · Supporting Material · Impact · Remediation |
| FIRST CVSS 3.1 / 4.0 | 심각도 계산기 내장 |
| HackerOne Hacktivity | 같은 호스트 공개 리포트로 중복 위험 표시 |

## 8. 안전 Guard 명세

아래 규칙은 모두 `fg-guard` 코드로 강제한다. 프롬프트, 설정 파일 수정, AI 의 요청으로 끌 수 없다. 위반은 거부하고 감사 로그에 기록하며, 같은 의도를 다른 형태로 재시도하지 않는다.

### 8.1 동의
- 스코프 지문 = 정규화한 (프로그램 핸들, in/out-of-scope 목록, 정책 해시, 가져온 시각) 의 SHA-256.
- 사람이 **TTY 에서 직접** `페더그램 동의 <지문 앞 8자리> <무작위 확인 단어>` 를 입력해야 한다. 표준 입력이 TTY 가 아니면 거부 (AI 나 스크립트가 대신 입력하는 것을 어렵게 함).
- 동의 기록은 로컬 키로 서명해 저장. 스코프가 바뀌면 지문이 바뀌고 동의가 무효가 된다. 만료 기본값 30일.
- MCP 모드에서도 동의는 별도 터미널의 `feathergram consent` 로만 가능하다. MCP 도구에는 동의 기능이 없다.

### 8.2 요청 검사 (순서대로, 하나라도 실패하면 거부)
1. **동의**: 유효한 동의가 현재 스코프 지문과 일치
2. **스코프**: 호스트가 in-scope 목록에 일치 (와일드카드는 하위만, apex 는 명시된 경우만), out-of-scope 가 항상 우선. URL 자산은 그 경로 아래만. **DNS 해석 후 IP 도 재검사** (사설·링크로컬·메타데이터 IP 차단, DNS 리바인딩 방지)
3. **메서드**: GET / HEAD / OPTIONS 만. 요청 본문 금지
4. **내용**: 페이로드 패턴, 인증 헤더·쿠키, 대입·퍼징 패턴(같은 경로 값만 바꾼 반복) 차단
5. **정책**: 프로그램이 금지한 점검 유형 (자동화 금지, 포트 스캔 금지 등) 차단
6. **속도**: 호스트별·전체 토큰 버킷 (프로그램 규칙 값, 없으면 초당 2회)
7. **예산**: 실행당 요청 수·시간 상한
8. **STOP**: `feathergram stop`, Ctrl+C, STOP 파일 감지 시 즉시 모든 요청 중단
9. **식별**: 프로그램이 요구하는 헤더(예: `X-HackerOne-Research: <사용자명>`)와 User-Agent 자동 부착
10. **리다이렉트**: 자동 추적 안 함. 리다이렉트 대상도 1번부터 다시 검사

### 8.3 하지 않는 것 (코드로 불가능하게)
로그인·자격 증명 사용, 대입·퍼징, 익스플로잇 페이로드, 상태 변경, 다른 사용자 데이터 열람·저장, 발견한 키·토큰 사용, 탈취 가능 리소스 실제 등록, DoS 성격의 요청, **플랫폼에 자동 제출**.

### 8.4 감사 로그
- append-only JSONL, 각 줄에 `prev_hash` 와 `hash` (SHA-256). 요청·거부·동의·STOP·AI 도구 호출을 모두 기록.
- `feathergram audit verify` 로 변조 여부 확인. 리포트에 "모든 요청은 식별 헤더가 붙은 읽기 전용이었다"는 요약과 로그 해시를 첨부할 수 있다.

### 8.5 능동 점검 (4단계, 선택)
프로그램 정책이 명시적으로 허용하고, 사용자가 본인 테스트 계정을 등록한 경우에만 별도 플래그로 켠다. 이때도 읽기 전용, 본인 계정 간 접근제어 확인, 무해한 마커만 허용. MVP 에는 포함하지 않는다.

### 8.6 시험
Guard 는 단위 테스트와 속성 기반 테스트(proptest)로 "스코프 밖 호스트·금지 메서드·본문 포함 요청은 어떤 입력에서도 통과하지 않는다"를 검증한다. CI 에서 Guard 커버리지 하한을 둔다.

## 9. 에이전트 루프

```
계획(Planner, 큰 모델)  → 작업 트리 갱신, 다음 도구 호출 선택
실행(Executor, 코드)    → fg-recon / fg-checks 호출 (Guard 경유)
분류(Triage, 작은 모델) → 단서 점수: 보상 가능성, 증거 강도, 중복 위험, 프로그램 제외 유형 여부
검증(Validator, 코드+AI)→ 같은 관찰을 다시 재현해야 Finding 으로 승격
보고(Reporter, AI)      → 증거 기반 초안. 증거에 없는 내용은 쓰지 않음
```

- 단서 우선순위는 Feather 와 같다: 서브도메인 탈취 후보 → 노출 파일 → JS·소스맵 속 키 → 인증 없는 API → 자격 증명 포함 CORS.
- 정지 조건: 새 단서 없음, 예산·시간·비용 한도, STOP.
- HackerOne 은 2026년부터 AI 에이전트(Hai)로 스팸·중복·정보성 리포트를 자동 종료하고, 제출자의 책임을 강조한다. 그래서 **보고 품질 게이트**를 둔다: 재현 단계와 증거가 없는 항목, 프로그램 제외 유형, 자격 증명 없는 CORS 같은 N/A 단골 유형은 초안을 만들지 않고 이유만 표시한다. 제출은 항상 사람이 직접 한다.

## 10. 로드맵

| 단계 | 내용 | 완료 기준 |
|---|---|---|
| 0. 뼈대 (1~2주) | 워크스페이스, fg-core, fg-guard, fg-audit, fg-consent, 테스트 | 스코프 밖·금지 요청이 모든 테스트에서 거부되고, 감사 로그 검증 통과 |
| **1. MVP (3~5주)** | 아래 MVP 범위 | 공개 H1 프로그램 하나에 대해 스코프 가져오기부터 제출 초안까지 단독 실행 |
| 2. 에이전트 (3~4주) | AI 계획 루프와 tool calling, JS 분석, CORS, MCP 서버 모드, TUI | AI 가 단서를 골라 점검을 이어 가고, Claude Code 에서 MCP 로 같은 흐름 실행 |
| 3. 운영 (2~3주) | 변화 감시(watch, 새 자산만), H1 리포트 동기화, Hacktivity 중복 표시, 비용 대시보드 | 매일 실행 시 🆕 항목만 보고 |
| 4. 확장 | 능동 점검(정책 허용 + 테스트 계정), Bugcrowd·Intigriti·YesWeHack 어댑터 | 정책 허용 프로그램에서만 켜짐 |

### 추천 MVP 범위

1. `init` 마법사: Claude · Gemini · OpenAI · Ollama 4종 선택, 키체인 저장
2. 스코프: H1 Hacker API + bounty-targets-data + 붙여넣기, 정책 텍스트에서 속도·식별 헤더·금지 유형 추출
3. 동의(TTY) + Guard 전체 + 감사 로그
4. 정찰: CT 로그 수동 서브도메인 수집, 생존 확인(HEAD/GET), 기본 정보 수집
5. 점검: 노출 파일, 서브도메인 탈취 지문, Nuclei 안전 부분집합 템플릿 로더
6. AI 는 **분류와 리포트 작성에만** 사용 (점검 순서는 결정적 코드)
7. 원장(SQLite) + HackerOne 초안(영어 본문 + 한국어 메모) + HTML 리포트

MVP 에서 AI 자율 계획을 빼는 이유: 가장 먼저 증명해야 할 것은 "안전하게 끝까지 돈다"와 "제출할 만한 초안이 나온다"이고, AI 자율성은 Guard 가 검증된 다음에 얹는 편이 위험과 비용이 모두 낮다.

## 11. 열린 질문

1. 저장소 공개 여부: 오픈소스(MIT/Apache-2.0)로 공개할지, 비공개로 둘지
2. Feather 2.2.0 사용자의 설정·원장 파일을 가져오는 마이그레이션이 필요한지
3. 첫 목표 플랫폼을 HackerOne 하나로 확정해도 되는지

## 참고 자료
- HackerOne Hacker API: https://api.hackerone.com/hacker-reference
- HackerOne, AI 리포트 증가와 대응: https://www.hackerone.com/blog/ai-driven-report-volume-insights-and-actions
- 오픈소스 AI 펜테스트 도구 비교 (Strix, Shannon, PentAGI, PentestGPT, HexStrike, CAI): https://aikido.dev/blog/top-open-source-ai-pentesting-tools
- genai 크레이트 (다중 AI 공급자): https://docs.rs/crate/genai
- rig-core 크레이트: https://docs.rs/crate/rig-core/0.41.0
- ProjectDiscovery 오픈소스 도구: https://docs.projectdiscovery.io/opensource/
