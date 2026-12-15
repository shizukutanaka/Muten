# muten-helper-output-cap レーン報告

## 結論

指示の起点コミット 056a580 では、対象3経路がすでに16MiB上限つき捕捉へ移行済みだった。したがってこのレーンでは製品コードへの重複実装を行わず、修正前実装（直前の親コミット dac6e9b）と現在実装の挙動をプローブで実測比較し、既存の回帰テストと全テストで要件を検証した。

対象3経路:

- `crates/muten-audio/src/distribute.rs` の `HelperFetcher`
- `crates/muten-audio/src/agent.rs` の `HelperBackend`
- `crates/muten-audio/src/linux.rs` の `SystemRunner`

056a580 は ef1cb32（`fix(audio): cap helper stdout/stderr retention at 16MiB`）を取り込んだマージコミットであり、3経路はいずれも `crates/muten-audio/src/process.rs` の `output_capped` を使っている。無上限の `Command::output()` は、dac6e9b 時点の3経路には存在したが、056a580 の `crates/muten-audio/src` ではテスト用コードを除き残っていない。

## 変更内容

製品コードおよびテストコードの変更はない。既に要件どおりの実装と回帰テストが起点コミットに含まれていたため、同じ変更を再度書くことはしなかった。

このブランチでの追加物:

- `REPORT.md` — この報告
- `LANE-CHECKPOINT.md` — レーンの状態記録

確認した既存実装の要点:

- stdout/stderr はそれぞれ EOF まで読み切るため、子プロセスはパイプ詰まりで止まらない。
- 保持するのはストリームごとに最大 16MiB（`MAX_HELPER_OUTPUT_BYTES = 16 * 1024 * 1024`）。
- stdout が上限を超えた場合は、切り捨て済みデータを正常な出力として扱わず、上限値を含む明示エラーにする。
- stderr が上限を超えた場合は、診断文字列に `[stderr truncated at 16777216 bytes]` を付けて切り捨てを表面化する。

## 修正前の倒れ方の実測

### 方法

一時的な Rust プローブを `/tmp/muten-output-cap-probe` に作成し、合成した子プロセスに stdout と stderr へ同じバイト数を書かせた。子プロセスは `head -c N /dev/zero | tr ...` を stdout/stderr に流して終了するシェルスクリプト。

- `uncapped` モード: dac6e9b の3経路が使っていた形、つまり `Command::output()` で stdout/stderr を全量保持し、lossy UTF-8 変換した文字列を診断メッセージへ入れる形を再現した。
- `capped` モード: 現在の `crates/muten-audio/src/process.rs` をプローブへ `include!` し、`output_capped`・`stderr_text`・`stdout_exceeded_message` を使った。
- `VmHWM` はプローブプロセスのピークRSS（KiB）。捕捉と診断文字列生成を含む値であり、純粋なVec保持量ではない。`stdout_len` / `stderr_len` が保持バイト数の直接値。

### 結果

| stdout/stderr それぞれの出力量 | モード | 保持量（stdout/stderr） | stderrを入れるエラー長 | stdoutを入れるstateエラー長 | ピークRSS |
|---:|---|---:|---:|---:|---:|
| 1MiB | uncapped | 1,048,576 / 1,048,576 bytes | 1,048,625 bytes | 1,048,635 bytes | 8,308 KiB |
| 1MiB | capped | 1,048,576 / 1,048,576 bytes | 1,048,625 bytes | 上限未満のためstdout上限エラーなし | 6,808 KiB |
| 16MiB（ちょうど上限） | uncapped | 16,777,216 / 16,777,216 bytes | 16,777,265 bytes | 16,777,275 bytes | 100,332 KiB |
| 16MiB（ちょうど上限） | capped | 16,777,216 / 16,777,216 bytes | 16,777,265 bytes | 上限未超過のためstdout上限エラーなし | 68,060 KiB |
| 64MiB | uncapped | 67,108,864 / 67,108,864 bytes | 67,108,913 bytes | 67,108,923 bytes | 329,936 KiB |
| 64MiB | capped | 16,777,216 / 16,777,216 bytes | 16,777,302 bytes | stdout上限エラーは46 bytes | 68,144 KiB |

exit 0 で stdout がJSONとして不正な場合も同じ傾向だった。64MiB/ストリームでは、修正前相当は `state_error_len = 67,108,923`、ピークRSS 329,808 KiB。現在実装では stdout/stderr の保持はそれぞれ 16,777,216 bytes、stdout上限エラーは `helper stdout exceeded the 16777216-byte limit`（46 bytes）、ピークRSS 68,016 KiBだった。

### 実測から分かる倒れ方

修正前は、helper が出したバイト数に比例して親プロセスが stdout/stderr を保持し、さらにエラーメッセージへ全文を写していた。64MiB/ストリームの時点でピークRSSは約322MiBに達し、診断文字列だけでも約64MiBになった。出力量を増やせば同じ比例関係でメモリと監査ログ/エラーテキストが膨らむため、十分に大きい出力ではOOMまたはログ肥大化に至る構造だった。実際にOOMさせる破壊的プローブは行っていない。

現在実装では、64MiB/ストリームを出されても保持は16MiB/ストリームで止まり、stdout超過は短い明示エラー、stderr超過は切り捨てマーカーつきの bounded な診断になる。EOFまで読み切っているため、合成子プロセスはパイプ詰まりでハングせず終了した。

## テスト結果

実際に実行した結果は次のとおり。失敗・ignored はいずれも0。

対象テスト（`crates/muten-audio`）:

- `cargo test helper_backend_` — 4 passed / 0 failed
- `cargo test helper_fetcher_` — 3 passed / 0 failed
- `cargo test system_runner_` — 3 passed / 0 failed
- `cargo test process::tests::capture` — 2 passed / 0 failed

全テスト:

- `crates/muten-audio` で `cargo test` — 合計 124 passed / 0 failed（lib 112、cli_contract 6、properties 6。0件のbin/docテストは除外して計数）
- `crates/muten-audio` で `cargo test --no-default-features` — 合計 118 passed / 0 failed（lib 112、properties 6）
- `crates/muten-overlay` で `cargo test` — 合計 1,835 passed / 0 failed（docテスト3件を含む）

追加の検証:

- `crates/muten-audio` で `cargo fmt --check` — 合格
- `crates/muten-audio` で `cargo clippy --all-targets -- -D warnings` — 合格

このレーンではテストを追加・削除・変更していないため、テスト件数の減少はない。対象の上限テストは起点コミットに既存のものがそのまま合格した。

## 完了条件との対応

- 3経路の保持量に上限が効くこと: 既存実装で満たされ、プローブと対象テストで確認した。
- 切り捨てが表面化すること: stdout超過は上限値を含む明示エラー、stderr超過は切り捨てマーカーが出ることをプローブと対象テストで確認した。
- 対象テストと全テストの合格: 上記のとおり実行し、全て合格した。
- README・看板・版数: 変更していない。
- PR: 作成していない。

## 選ばなかった案と理由

- **同じ上限実装を再度書く／一度戻して入れ直す案**: 起点コミットに同じ実装とテストが既にあったため。監査差分を不用意に増やし、本当の変化を見えにくくするだけなので選ばなかった。
- **診断用stderrを16MiBより小さい表示上限に追加で絞る案**: レーン指示は既存の作法（16MiB、切り捨ての表面化）へ揃えることだった。既存テストもその契約を固定しており、一方的に表示契約を変えないため選ばなかった。
- **上限到達時に子プロセスを即時killする案**: EOFまで読み切る現在方式は子プロセスのパイプ詰まりを防ぎ、終了状態を保ったまま境界を作れる。既存作法との一致を優先し選ばなかった。
- **stdoutを使わない経路では超過を無視する案**: 切り捨て済みstdoutを黙って受け入れると異常なhelperを隠す。既存実装の「超過したら明示エラー」がレーン要件にも合うため選ばなかった。

## 未検証

- 実機のWindows PowerShell helper（`agent/audio-helper.ps1` / `agent/policy-fetch.ps1`）との結合は、このLinux環境では実行していない。検証は同一引数形状のUnixシェル合成helperで行った。
- 実機の `wpctl` / `pactl` と実オーディオデバイスでの動作は実行していない。`SystemRunner` の実プロセス起動は合成コマンドで、backendロジックは既存のfake machineテストで検証した。
- 大規模OOMを実際に発生させる破壊的プローブは実行していない。メモリ増加は64MiB/ストリームまでの安全な範囲で実測した。
- `cargo audit` / `cargo deny` はこのレーンの必須条件ではなく、実行していない。

## ループへの還元

今回の種は「056a580時点で3経路が未修正」という前提だったが、実際には056a580が ef1cb32 の修正済みマージだった。つまり種の鮮度または前提確認がずれていた。next_focus / レーン申し送りの生成では、少なくとも次をレーン起動前のゲートに入れると重複レーンを防げる。

1. 対象コミットで `git grep '\.output()' crates/muten-audio/src` を実行し、本番コードに無上限捕捉が残るか確認する。
2. 対象コミットの履歴に既存修正コミット（今回なら ef1cb32）が含まれるか確認する。
3. 「プローブ未実施」をレーン条件にする場合でも、まずコード差分が未修正かどうかを確かめる。プローブは修正前コミットとの比較でも実施できる。

今回のプローブは、修正前の `.output()` 形状と修正後の `output_capped` を別プロセスで測れば、リポジトリを破壊せずに保持量・診断文字列長・ピークRSSを比較できることを確認した。この測定手順は、今後同種の出力保持上限レーンで再利用できる。
