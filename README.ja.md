# pubcheck

[English](README.md)

**公開する前に、ファイルを確認。** pubcheck はフォルダ・アーカイブ・Office 文書・PDF・画像を調べ、うっかり公開しがちな情報を見つけます。

- **秘密情報** — パスワード、API キー、トークン、秘密鍵（AWS・Azure・GitHub・Slack・Stripe・OpenAI・Anthropic・Google など）
- **個人情報** — メールアドレス、日本の電話番号・郵便番号・住所・氏名・マイナンバー
- **隠れたメタデータ** — 作成者・最終更新者名、会社名、コメントの作成者、写真の GPS 位置情報、機器のシリアル番号

[gitleaks](https://github.com/gitleaks/gitleaks) などの秘密情報スキャナはソースコードと git 履歴を見ます。pubcheck は「これを公開して大丈夫？」のもう半分、**ファイルそのもの**（`.docx` や `.zip` の中身、写真の EXIF など）を見ます。日本語テキストに標準対応しています。

- 必須の依存ライブラリなし（Python 3.10 以上）
- 見つかった値は**既定で伏せ字**。レポート自体を安全に共有できます
- テキスト・JSON・SARIF 出力（GitHub のコードスキャンに対応）
- CLI・CI・pre-commit フックで使えます
- メッセージは英語と日本語

## インストール

```sh
pip install "pubcheck[all]"   # 推奨: PDF本文・HEIC・旧形式 .doc/.xls に対応
pip install pubcheck          # 本体のみ（依存なし）
```

PyPI 公開前はソースから:

```sh
pip install "git+https://github.com/Dempsey358/pubcheck"
```

## 使い方

```sh
pubcheck .                        # カレントフォルダを検査
pubcheck release.zip slides.pptx  # ファイルやアーカイブを指定
pubcheck . --lang ja              # 日本語で表示
```

終了コード: `0` 問題なし（`--fail-on` 以上なし）、`1` 検出あり、`2` 使い方・設定のエラー。

## 対応形式

| 種類 | 拡張子・形式 | 調べる内容 |
|---|---|---|
| テキスト | テキストとして読めるもの（UTF-8・UTF-16・Shift_JIS/CP932） | 全ルール |
| アーカイブ | `.zip` `.tar` `.tar.gz` `.gz`（5 階層まで） | 中の全ファイル |
| Office (OOXML) | `.docx` `.xlsx` `.pptx` など | 本文・コメント・文書プロパティ・変更履歴の作成者 |
| Office（旧形式） | `.doc` `.xls` `.ppt` | テキスト（`olefile` があると精度向上） |
| OpenDocument | `.odt` `.ods` `.odp` | 本文と `meta.xml` |
| PDF | `.pdf` | 文書情報・XMP。`pypdf` があればページ本文も |
| 画像 | JPEG・PNG・WebP・TIFF、`pillow-heif` があれば HEIC | EXIF の GPS・作者・機種・シリアル、XMP、テキストチャンク |

形式は拡張子ではなく中身で判定します。暗号化されたアーカイブ・PDF は中を読めないため `encrypted` として報告します。

## ルール

一覧は `pubcheck --list-rules --lang ja`。カテゴリは `secret`（秘密情報）・`pii`（個人情報）・`metadata`（メタデータ）。ログや設定に残った `C:\Users\<ユーザー名>` や `/home/<ユーザー名>` も `user-home-path`（重要度 low）として、curl のコマンド例やログに残った `Authorization` ヘッダーの認証情報は `http-auth-header`（重要度 high）として報告します。`example.com` のアドレス、`xxxx`、`your-api-key`、`dummy` などのよくあるダミー値は自動で除外します。

## 自分の実名を必ず見つける: `--deny-list`

汎用パターンでは、あなたの実名・自宅住所・社内のホスト名はわかりません。**公開しない**ファイルに 1 行 1 語で書いて渡してください。

```sh
pubcheck . --deny-list ~/.pubcheck-deny.txt
```

本文・メタデータのどこにあっても `custom-deny` として報告します。大文字小文字・全角半角の違いは無視します。

## 設定・除外

- `.pubcheck.json`（`exclude` / `disable` / `allow` / `deny`）をカレントフォルダに置くと自動で読み込みます。公開する設定ファイルに実名は書かず、`--deny-list` を使ってください。
- 行に `pubcheck:ignore` と書くとその行を無視します。
- `--write-baseline` で現在の検出を「確認済み」として記録し、`--baseline` で無視できます。ベースラインには値ではなくハッシュだけを保存します。

CI・pre-commit・ライブラリとしての使い方は [README.md](README.md) を参照してください。

## 制限

- pubcheck は問題を**見つける**だけで、削除はしません。元ファイルを直してください（写真は位置情報なしで書き出し、Office は「ドキュメント検査」）。
- 文中の氏名検出は手がかり（`氏名:` などのラベル、`様` などの敬称）に頼ります。絶対に漏らしたくない名前は `--deny-list` へ。
- 画像内の文字（スクリーンショット）は読みません（OCR なし）。
- git 履歴は調べません。gitleaks を使ってください。
- 何も出なくても安全の保証にはなりません。公開するものは自分でも確認してください。

## ライセンス

[MIT](LICENSE)
