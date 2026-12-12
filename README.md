# 페더그램 (Feathergram)

**HackerOne 버그바운티 전용** 읽기 전용 점검 도구입니다. Rust 로만 작성했고, 설치 없이 실행 파일 하나로 동작합니다.

> 핵심 원칙: **AI 는 제안하고, Guard 가 결정한다.**
> AI 가 무엇을 말하든, 대상 페이지에 무엇이 쓰여 있든(프롬프트 인젝션), 스코프 밖 요청과 위험한 요청은 코드에서 막힙니다.

이 도구는 **허가된 버그바운티 프로그램**에서, 그 프로그램의 정책과 스코프 안에서만 쓰기 위한 것입니다.

## 할 수 있는 것 (MVP)

| 단계 | 내용 |
|---|---|
| 설정 | `feathergram init`: H1 사용자명, AI 공급자(Claude · Gemini · OpenAI · Ollama) 선택, 키는 OS 키체인에 저장 |
| 스코프 | HackerOne Hacker API, [bounty-targets-data](https://github.com/arkadiyt/bounty-targets-data), 직접 붙여넣기. 정책 원문에서 속도 제한·식별 헤더·자동화 금지 문구 추출, 스코프 지문 계산 |
| 동의 | 사람이 **터미널에서 직접** `페더그램 동의 <지문 8자리> <확인 단어>` 입력. 스코프 지문에 묶이고 HMAC 서명, 기본 30일 |
| 정찰 | CT 로그(crt.sh) 수동 서브도메인 수집 → 루트 페이지 GET 으로 생존·상태·제목·서버 확인 |
| 점검 | 노출 파일(.git, .env, .DS_Store, server-status, Spring Actuator), 서브도메인 탈취 지문, Nuclei 템플릿 **안전 부분집합** 로더 |
| 검증 | 맞은 항목은 같은 요청을 한 번 더 보내 재현돼야 `재현됨` |
| AI | **단서 분류와 리포트 문장 작성에만** 사용. 설정이 없어도 전부 동작 |
| 원장·리포트 | SQLite 원장, 실행 간 비교(🆕), HackerOne 제출 초안(영어 본문 + 한국어 메모), HTML 리포트 |

## 안전 장치 (모두 코드로 강제)

모든 대상 요청은 `fg-guard` 의 `Guard` 를 거칩니다. 대상용 HTTP 클라이언트는 `Guard` 안에 숨겨져 있고, `Guard` 는 검증된 동의 없이는 만들어지지 않습니다.

1. **STOP**: `feathergram stop`, STOP 파일, Ctrl+C → 즉시 정지
2. **동의**: 현재 스코프 지문과 일치하고 만료되지 않았는지 요청마다 확인
3. **스코프**: out-of-scope 우선, `*.example.com` 은 하위 도메인만, URL 자산은 그 경로 아래만, 기본 포트만, IP 직접 접근·사용자 정보 URL 거부
4. **메서드**: GET / HEAD / OPTIONS 만 (타입으로 제한), 요청 본문 금지
5. **내용**: 인증·쿠키·우회 헤더 금지, 페이로드 패턴(XSS·SQLi·경로 탐색·SSRF 등) 거부, 같은 경로에 쿼리만 바꾼 반복(대입·퍼징) 차단
6. **정책**: 자동화 금지 문구가 있는 프로그램에는 능동 요청을 아예 보내지 않음
7. **예산**: 실행당 요청 수(기본 2,000)·시간(기본 1시간) 상한
8. **속도**: 전체·호스트별 토큰 버킷. 정책 값이 있으면 그 값, 없으면 초당 2회. 사용자는 낮출 수만 있음
9. **DNS 재검사**: 연결 시점에 해석한 IP 를 검사해 사설·루프백·링크로컬(클라우드 메타데이터)·예약 주소 차단. 검사와 연결이 같은 해석 결과를 써서 DNS 리바인딩 틈이 없음. 대상 요청은 프록시를 쓰지 않음
10. **식별**: 프로그램이 요구하는 헤더(예: `X-HackerOne-Research: <사용자명>`)와 User-Agent 자동 부착
11. **리다이렉트**: 자동으로 따라가지 않음. 따라갈 때는 Guard 를 처음부터 다시 거침
12. **감사 로그**: 요청·거부·동의·STOP·AI 호출을 해시 체인 JSONL 로 기록. `feathergram audit verify` 로 변조 확인

하지 않는 것: 로그인·자격 증명 사용, 대입·퍼징, 익스플로잇 페이로드, 상태 변경, 다른 사용자 데이터 열람·저장, 발견한 키·토큰 사용(증거에서 가림), 탈취 가능 리소스 실제 등록, DoS 성격의 요청, **플랫폼 자동 제출**.

## 설치

```bash
git clone https://github.com/DevToolXD/feathergram
cd feathergram
cargo build --release
./target/release/feathergram --help
```

Rust 1.85 이상이 필요합니다. 결과물은 실행 파일 하나입니다 (SQLite 내장, TLS 는 rustls).

## 사용 순서

```bash
feathergram init                         # 처음 한 번: H1 사용자명, AI 공급자 선택 (건너뛰어도 됨)
feathergram programs rank                # 공개 프로그램 순위 (선택)
feathergram scope h1:acme --policy policy.txt   # 스코프·정책 가져오기, 지문 확인
feathergram consent                      # 정책을 읽은 뒤 터미널에서 직접 동의
feathergram hunt                         # 정찰 + 점검 + AI 분류
feathergram leads                        # 단서 목록
feathergram report <단서 ID>             # 제출 초안 (품질 게이트 통과 시)
feathergram report --html                # HTML 리포트
feathergram ledger mark <단서 ID> duplicate
feathergram stop                         # 즉시 정지 (해제: stop --clear)
feathergram audit verify                 # 감사 로그 검증
feathergram status                       # 설정·동의 상태
```

### 스코프 출처

- `--from h1-api`: HackerOne API 토큰과 사용자명이 있으면 기본값. 정책 원문까지 가져옵니다.
- `--from bounty-targets`: 토큰 없이 공개 프로그램 스코프만. 정책 원문이 없으니 프로그램 페이지의 정책을 파일로 저장해 `--policy` 로 넣는 것을 권장합니다.
- `--from paste --file scope.txt`: 한 줄에 자산 하나, `!` 로 시작하면 out-of-scope, `#` 은 주석.

```text
*.example.com
https://app.example.org/api
!admin.example.com
```

### AI 공급자

| 공급자 | 키 | 기본 모델 (리포트 / 분류) |
|---|---|---|
| Claude | `ANTHROPIC_API_KEY` 또는 키체인 | `claude-sonnet-5-5` / `claude-haiku-5-5` |
| Gemini | `GEMINI_API_KEY` 또는 키체인 | `gemini-3.8-flash` / `gemini-3.5-flash-lite` |
| OpenAI | `OPENAI_API_KEY` 또는 키체인 | `gpt-6.2-astra` / `gpt-6-luna` |
| Ollama | 필요 없음 | `qwen3` / `qwen3` (주소 기본 `http://127.0.0.1:11434`) |

모델 이름은 `init` 에서 바꿀 수 있습니다. OpenAI 항목에 다른 주소를 넣으면 OpenAI 호환 엔드포인트로 쓸 수 있습니다.
AI 에게는 HTTP 도구를 주지 않으며, 대상 응답은 `<untrusted_target_data>` 블록으로 감싸고 길이를 제한해 넘깁니다. 실행당 호출 수·토큰 상한이 있고, 한도에 닿으면 AI 없이 계속합니다.

### 사용자 템플릿

`<데이터 디렉터리>/templates/*.yaml` 에 Nuclei 형식 템플릿을 넣으면 함께 씁니다. 단, 아래 안전 부분집합만 받아들이고 나머지는 거부 이유와 함께 건너뜁니다.

- `http` 프로토콜만, 메서드 GET/HEAD, `{{BaseURL}}`/`{{RootURL}}` 로 시작하는 고정 경로 (변수·`..` 금지)
- 매처는 `word`, `status`, `regex` 만
- `body`, `raw`, `payloads`, `fuzzing`, `attack`, `headers`, `redirects: true`, 인터랙시, `dsl`, 다른 프로토콜, 워크플로가 있으면 거부

## 파일 위치

데이터 디렉터리 (`FEATHERGRAM_HOME` 으로 바꿀 수 있음):

- Linux `~/.local/share/feathergram`, macOS `~/Library/Application Support/feathergram`, Windows `%APPDATA%\feathergram`
- `programs/` 스코프, `consent/` 동의 기록과 서명 키, `audit.jsonl` 감사 로그, `ledger.db` 원장, `reports/` 초안·HTML, `STOP`

설정 파일: `~/.config/feathergram/config.toml` (플랫폼별 설정 디렉터리). API 키는 여기 저장하지 않습니다.

## 구조

```
crates/
  fg-core     공통 타입 (Program, Asset, Lead, Evidence)
  fg-scope    스코프 파싱·일치 판정, 정책 규칙 추출, 지문
  fg-consent  TTY 동의, 지문 바인딩, HMAC 서명
  fg-guard    Guard · GuardedClient · PassiveClient · 속도 제한 · DNS 재검사
  fg-audit    해시 체인 감사 로그
  fg-recon    CT 로그 수동 정찰, 생존 확인
  fg-checks   Nuclei 안전 부분집합 엔진, 증거 비밀 가림
  fg-llm      LlmProvider 트레이트, Claude/Gemini/OpenAI/Ollama 어댑터, 분류·작성 프롬프트
  fg-ledger   SQLite 원장
  fg-report   품질 게이트, H1 초안, HTML 리포트
  fg-cli      명령줄 (`feathergram`)
templates/    기본 점검 템플릿 (YAML)
docs/design.md  설계 문서
```

## 개발

```bash
cargo test --workspace      # Guard·스코프는 proptest 속성 테스트 포함
cargo clippy --workspace --all-targets
```

## 다음 단계 (MVP 에 없음)

- AI 계획 루프(tool calling), JS·소스맵 분석, CORS 점검
- MCP 서버 모드, TUI
- 웹 아카이브 URL 수집, CNAME 자동 확인
- CVSS 계산기, Hacktivity 중복 표시, H1 리포트 동기화, 변화 감시(watch)
- Bugcrowd · Intigriti · YesWeHack 어댑터

## 고지

서브도메인 탈취 지문은 [EdOverflow/can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) (CC BY 4.0) 의 공개 정보를 참고했습니다. 템플릿 형식은 [ProjectDiscovery Nuclei](https://github.com/projectdiscovery/nuclei-templates) 형식의 부분집합입니다.
