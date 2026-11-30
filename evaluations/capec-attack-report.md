# CAPEC→ATT&CK 公式Mapping分析

CAPEC XMLの`ATTACK` taxonomy mappingとCAPEC親子関係だけを使った、再現可能な分類結果です。
Embedding、LLM、Graph Link Predictionなどの意味的補完は適用していません。
CAPECの説明本文やATT&CK名などの公式項目は原文を保持しています。

## 全CAPEC

| 状態 | 件数 | 割合 |
|---|---:|---:|
| 直接Mapping | 177 | 31.66% |
| 親CAPECから継承 | 161 | 28.80% |
| 未解決 | 221 | 39.53% |
| 合計 | 559 | 100.00% |

## CVE 42件から到達したCAPEC

対象CAPEC: 215件

| 状態 | 件数 | 割合 |
|---|---:|---:|
| 直接Mapping | 75 | 34.88% |
| 親CAPECから継承 | 79 | 36.74% |
| 未解決 | 61 | 28.37% |
| 合計 | 215 | 100.00% |

## 非推奨CAPEC

現行集計から除外した非推奨CAPEC: 56件

## 分類規則

- `direct`: 自身のCAPEC XMLにATT&CK taxonomy mappingがある。
- `inherited`: 自身にはなく、親または祖先CAPECに公式mappingがある。
- `unresolved`: 自身と親系譜のいずれにも公式mappingがない。

## 人手レビュー

[人間向けレビュー正本](capec-attack-review.md)へ候補、判定、理由を追記し、
一定数のレビュー後に未接続理由の分類と次の補完方式を決定します。
レビュー結果の分析と次方式の選定は[こちら](capec-attack-review-analysis.md)です。
今回の機械処理は意味的な候補生成や人手判断を代行しません。
