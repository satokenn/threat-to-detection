# CAPEC→ATT&CK 未解決レビューの選定方法

## 目的と母集団

工程1で生成した[`capec-attack-mappings.json`](capec-attack-mappings.json)を固定入力とし、
`mapping_status == "unresolved"`の221件から、レビューの再現性と層の偏りを確認できる30件を選定した。
選定時点のCAPEC XMLは615件（active 559件、非推奨56件）であり、非推奨を除いた現行559件のうちの未解決221件を母集団とした。

## 再現可能な層化ルール

各レコードを次の3属性で層化した。

- `reachable`: `reachable_from_evaluation_cves`が`true`かどうか
- `parent`: `parent_capec_ids`が空でないかどうか
- `flow`: `execution_flow`が空でないかどうか

層内順序は、`SHA-256("issue-35-stage-2-v1:" + capec_id)`の昇順で固定した。
CAPEC IDの数値順をそのまま使わないことで、IDの年代や並びに由来する選択順の偏りを避けた。
各非空層から最低1件を確保し、残りを各層の母集団比率を目標にした不足量の大きい順に配分した。
同率の場合は、層の母集団数、層キーの辞書順で決定する。この手順で同じJSONとseedを使えば同じ30件になる。

| CVE到達 | 親CAPEC | Execution Flow | 母集団 | 配分 |
|---|---|---|---:|---:|
| なし | なし | なし | 29 | 3 |
| なし | なし | あり | 1 | 1 |
| なし | あり | なし | 77 | 10 |
| なし | あり | あり | 53 | 7 |
| あり | なし | なし | 9 | 1 |
| あり | なし | あり | 2 | 1 |
| あり | あり | なし | 3 | 1 |
| あり | あり | あり | 47 | 6 |
| **合計** |  |  | **221** | **30** |

最低1件の制約により、純粋な比例抽出よりも小さい層を厚く見ている。したがって、30件の比率を221件全体の推定値として扱わず、層ごとの観測と未接続理由の仮説生成に使う。

## 選定結果

| CAPEC | 名前 | CVE到達 | 親 | Flow |
|---|---|---:|---:|---:|
| CAPEC-5 | Blue Boxing | なし | あり | なし |
| CAPEC-7 | Blind SQL Injection | あり | あり | あり |
| CAPEC-10 | Buffer Overflow via Environment Variables | あり | あり | あり |
| CAPEC-12 | Choosing Message Identifier | なし | あり | あり |
| CAPEC-28 | Fuzzing | あり | なし | あり |
| CAPEC-66 | SQL Injection | あり | あり | あり |
| CAPEC-74 | Manipulating State | なし | なし | あり |
| CAPEC-103 | Clickjacking | なし | あり | あり |
| CAPEC-110 | SQL Injection through SOAP Parameter Tampering | あり | あり | あり |
| CAPEC-116 | Excavation | あり | なし | なし |
| CAPEC-121 | Exploit Non-Production Interfaces | なし | あり | あり |
| CAPEC-123 | Buffer Manipulation | なし | なし | なし |
| CAPEC-178 | Cross-Site Flashing | なし | あり | あり |
| CAPEC-183 | IMAP/SMTP Command Injection | なし | あり | あり |
| CAPEC-190 | Reverse Engineer an Executable to Expose Assumed Hidden Functionality | なし | あり | なし |
| CAPEC-194 | Fake the Source of Data | あり | あり | なし |
| CAPEC-261 | Fuzzing for garnering other adjacent user/sensitive data | あり | あり | あり |
| CAPEC-395 | Bypassing Electronic Locks and Access Controls | なし | あり | なし |
| CAPEC-400 | RFID Chip Deactivation or Destruction | なし | あり | なし |
| CAPEC-410 | Information Elicitation | なし | なし | なし |
| CAPEC-420 | Influence Perception of Scarcity | なし | あり | なし |
| CAPEC-424 | Influence Perception of Consensus or Social Proof | なし | あり | なし |
| CAPEC-500 | WebView Injection | なし | あり | あり |
| CAPEC-540 | Overread Buffers | あり | あり | あり |
| CAPEC-554 | Functionality Bypass | なし | なし | なし |
| CAPEC-598 | DNS Spoofing | なし | あり | なし |
| CAPEC-605 | Cellular Jamming | なし | あり | なし |
| CAPEC-610 | Cellular Data Injection | なし | あり | なし |
| CAPEC-621 | Analysis of Packet Timing and Sizes | なし | あり | なし |
| CAPEC-676 | NoSQL Injection | なし | あり | あり |

レビュー本体の各項目では、上記の機械欄（本文、Prerequisites、Execution Flow、親/兄弟IDと既存mapping）を変更せず、`### 人手レビュー`以下だけを追記した。ATT&CK IDを断定できない項目は候補欄を空欄にし、`ambiguous`または`no_reasonable_candidate`とした。
