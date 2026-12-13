package bio

import (
	"context"
	"fmt"
	"testing"
)

func TestUniversalTokenizerCombiningMarksAndScripts(t *testing.T) {
	if DefaultLanguageAnalyzer.Version() != LangAnalyzerVersion {
		t.Fatalf("unexpected analyzer version: %s", DefaultLanguageAnalyzer.Version())
	}

	// 1. Combining marks must never split Devanagari, NFD Latin, Arabic, or Thai.
	toksHindi := TokenizeMultilingual("स्मृति सूचकांक प्रणाली")
	if toksHindi["स्मृति"] == 0 || toksHindi["सूचकांक"] == 0 {
		t.Fatalf("Devanagari combining marks broken: %v", toksHindi)
	}

	toksNFD := TokenizeMultilingual("cafe\u0301 München tiếng việt")
	if toksNFD["cafe\u0301"] == 0 || toksNFD["münchen"] == 0 || toksNFD["tiếng"] == 0 || toksNFD["việt"] == 0 {
		t.Fatalf("diacritic Latin tokenization broken: %v", toksNFD)
	}

	toksArabic := TokenizeMultilingual("ذاكرة الفهرس السريع")
	if toksArabic["ذاكرة"] == 0 || toksArabic["الفهرس"] == 0 {
		t.Fatalf("Arabic tokenization broken: %v", toksArabic)
	}

	toksRussian := TokenizeMultilingual("Кэш индекса сессий")
	if toksRussian["кэш"] == 0 || toksRussian["индекса"] == 0 {
		t.Fatalf("Cyrillic tokenization broken: %v", toksRussian)
	}

	// 2. Korean Hangul emits full word + particle-stripped stem + 2-grams.
	toksKorean := TokenizeMultilingual("프록시에서 설정을 저장")
	if toksKorean["프록시에서"] == 0 || toksKorean["프록시"] == 0 || toksKorean["설정"] == 0 || toksKorean["프록"] == 0 {
		t.Fatalf("Korean agglutinative tokenization broken: %v", toksKorean)
	}

	// 3. Japanese mixed Katakana + Kanji emits Katakana word + bigrams/trigrams.
	toksJP := TokenizeMultilingual("メモリ設計とキャッシュ上限")
	if toksJP["メモリ"] == 0 || toksJP["設計"] == 0 || toksJP["キャッシュ"] == 0 || toksJP["上限"] == 0 {
		t.Fatalf("Japanese mixed-script tokenization broken: %v", toksJP)
	}

	// 4. Chinese (Simplified + Traditional) emits 2-gram + 3-gram.
	toksZH := TokenizeMultilingual("代理掉线与字體切換")
	if toksZH["代理"] == 0 || toksZH["掉线"] == 0 || toksZH["代理掉"] == 0 || toksZH["字體"] == 0 || toksZH["切換"] == 0 {
		t.Fatalf("Chinese tokenization broken: %v", toksZH)
	}

	// 5. Thai unspaced script preserves tone/vowel marks attached to base consonants.
	toksTH := TokenizeMultilingual("ระบบหน่วยความจำพร็อกซี")
	if toksTH["ควา"] == 0 || toksTH["วาม"] == 0 || toksTH["หน่"] == 0 || toksTH["พร็อ"] == 0 {
		t.Fatalf("Thai unspaced tokenization broken: %v", toksTH)
	}
}

func TestGlobalMultilingual8ScriptsRecallSearchAssociateAndQuietGate(t *testing.T) {
	svc, h, cfg := setupWorldTestLedger(t)
	ctx := context.Background()

	type scriptCase struct {
		name         string
		topic        string
		entryTitle   string
		entryBody    string
		hop2Title    string
		hop2Body     string
		sessionTitle string
		sessionText  string
		query        string
		noiseQuery   string
	}

	cases := []scriptCase{
		{
			name:         "Chinese-SimpTrad",
			topic:        "networking",
			entryTitle:   "代理掉线自动恢复与字體切換",
			entryBody:    "当移动网络切换导致代理掉线时，先检查「路由内核」状态并保留字體切換缓存。",
			hop2Title:    "路由内核看门狗策略",
			hop2Body:     "「路由内核」重启后须校验本地代理端口与回环地址。",
			sessionTitle: "排查代理掉线原因",
			sessionText:  "刚才 Wi-Fi 切 5G 后代理掉线了，字體切換界面也短暂卡顿。",
			query:        "代理掉线",
			noiseQuery:   "宇宙飞船燃料箱",
		},
		{
			name:         "Japanese",
			topic:        "architecture",
			entryTitle:   "メモリ設計の方針",
			entryBody:    "ローカルの「キャッシュ上限」を厳守し、再構築を高速化する。",
			hop2Title:    "キャッシュ上限の監視手順",
			hop2Body:     "「キャッシュ上限」を超過した場合は派生インデックスを安全に再生成する。",
			sessionTitle: "メモリ設計レビュー",
			sessionText:  "本日の議論ではメモリ設計とキャッシュ上限の妥当性を確認しました。",
			query:        "メモリ設計",
			noiseQuery:   "桜餅の甘味感想",
		},
		{
			name:         "Korean",
			topic:        "proxy",
			entryTitle:   "프록시 설정 규칙",
			entryBody:    "프록시에서 게이트웨이 포트를 고정하여 연결 끊김을 방지합니다.",
			hop2Title:    "게이트웨이 보안 경계",
			hop2Body:     "게이트웨이 포트는 로컬 루프백 바인딩만 허용합니다.",
			sessionTitle: "프록시 점검 기록",
			sessionText:  "프록시에서 설정을 변경한 뒤 게이트웨이 응답이 정상화되었습니다.",
			query:        "프록시 설정",
			noiseQuery:   "우주정거장 궤도 계산",
		},
		{
			name:         "Latin-Diacritics-FrDeVi",
			topic:        "i18n",
			entryTitle:   "Speicherlimit und café mémoire tiếng việt",
			entryBody:    "Prüfung des Speicherlimit für München Knoten, gestion mémoire réseau et bộ nhớ tiếng việt avec «contrôleur».",
			hop2Title:    "Contrôleur de débit régional",
			hop2Body:     "Le «contrôleur» applique la limite mémoire et vérifie le délai.",
			sessionTitle: "Notes mémoire München",
			sessionText:  "Vérification du Speicherlimit à München pour café mémoire et bộ nhớ tiếng việt.",
			query:        "Speicherlimit",
			noiseQuery:   "Pampelmuse Straßenbahnfahrt",
		},
		{
			name:         "Russian-Cyrillic",
			topic:        "indexing",
			entryTitle:   "Кэш индекса каталога",
			entryBody:    "Инкрементальный кэш индекса использует «журнал снимков» для быстрого поиска.",
			hop2Title:    "Политика журнала снимков",
			hop2Body:     "Файл «журнал снимков» хранится только в локальном каталоге кеша.",
			sessionTitle: "Отладка индексации",
			sessionText:  "Проверили кэш индекса при загрузке пятидесяти тысяч реплик.",
			query:        "кэш индекса",
			noiseQuery:   "подводная лодка арктика",
		},
		{
			name:         "Arabic",
			topic:        "storage",
			entryTitle:   "تصميم ذاكرة الفهرس",
			entryBody:    "تعتمد ذاكرة الفهرس على «محرك التجزئة» لتسريع الاستعلامات المحلية.",
			hop2Title:    "قواعد محرك التجزئة",
			hop2Body:     "يجب أن يبقى «محرك التجزئة» خالياً من الاعتماديات الخارجية.",
			sessionTitle: "مراجعة الذاكرة",
			sessionText:  "تم اختبار ذاكرة الفهرس مع خمسين ألف جولة محادثة بنجاح.",
			query:        "ذاكرة الفهرس",
			noiseQuery:   "مركبة فضائية قمرية",
		},
		{
			name:         "Hindi-Devanagari",
			topic:        "retrieval",
			entryTitle:   "स्मृति सूचकांक संरचना",
			entryBody:    "स्थानीय स्मृति सूचकांक में «अनुक्रमणिका पटल» का उपयोग किया जाता है।",
			hop2Title:    "अनुक्रमणिका पटल सीमा",
			hop2Body:     "«अनुक्रमणिका पटल» केवल स्थानीय कैश निर्देशिका में सुरक्षित रहता है।",
			sessionTitle: "स्मृति परीक्षण वार्ता",
			sessionText:  "हमने आज स्मृति सूचकांक की गति और सटीकता की जांच की।",
			query:        "स्मृति सूचकांक",
			noiseQuery:   "हिमालय पर्वतारोहण शिविर",
		},
		{
			name:         "Thai",
			topic:        "cache",
			entryTitle:   "นโยบายหน่วยความจำแคช",
			entryBody:    "ระบบจัดการหน่วยความจำแคชทำงานร่วมกับ「ตัวจัดเรียงดัชนี」แบบเพิ่มทีละส่วน",
			hop2Title:    "กฎของตัวจัดเรียงดัชนี",
			hop2Body:     "「ตัวจัดเรียงดัชนี」ต้องไม่เขียนทับไฟล์ต้นฉบับในโหมดอ่านอย่างเดียว",
			sessionTitle: "บันทึกการทดสอบหน่วยความจำ",
			sessionText:  "ตรวจสอบหน่วยความจำแคชและเวลาตอบสนองของระบบค้นหา",
			query:        "หน่วยความจำ",
			noiseQuery:   "ยานอวกาศดาวพฤหัสบดี",
		},
	}

	entryIDs := make(map[string]string, len(cases))
	hop2IDs := make(map[string]string, len(cases))
	sessIDs := make(map[string]string, len(cases))

	for i, tc := range cases {
		rec1, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
			Kind:           "decision",
			Topic:          tc.topic,
			Title:          tc.entryTitle,
			Body:           tc.entryBody,
			SourceType:     "told:human",
			IdempotencyKey: fmt.Sprintf("ml-e1-%02d", i),
		})
		if err != nil {
			t.Fatalf("%s record e1: %v", tc.name, err)
		}
		entryIDs[tc.name] = rec1.ID

		rec2, err := svc.Record(ctx, h, cfg.EntityID, RecordInput{
			Kind:           "boundary",
			Topic:          tc.topic,
			Title:          tc.hop2Title,
			Body:           tc.hop2Body,
			SourceType:     "told:human",
			IdempotencyKey: fmt.Sprintf("ml-e2-%02d", i),
		})
		if err != nil {
			t.Fatalf("%s record e2: %v", tc.name, err)
		}
		hop2IDs[tc.name] = rec2.ID

		sid := fmt.Sprintf("ml-sess-%02d", i)
		_, err = svc.SessionAppend(ctx, h, cfg.EntityID, SessionAppendInput{
			SessionID:      sid,
			Role:           "user",
			Title:          tc.sessionTitle,
			Topic:          tc.topic,
			Content:        tc.sessionText,
			IdempotencyKey: fmt.Sprintf("ml-turn-%02d", i),
		})
		if err != nil {
			t.Fatalf("%s session append: %v", tc.name, err)
		}
		sessIDs[tc.name] = sid
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// 1. Recall must hit the matching entry + surface session hint.
			recPage, err := svc.RecallV3Cached(h, cfg, RecallOptions{Query: tc.query, Limit: 5}, true)
			if err != nil {
				t.Fatalf("Recall failed: %v", err)
			}
			foundEntry := false
			for _, hit := range recPage.Entries {
				if hit.ID == entryIDs[tc.name] {
					foundEntry = true
				}
			}
			if !foundEntry {
				t.Fatalf("Recall(%q) missed entry %s; got %d entries", tc.query, entryIDs[tc.name], len(recPage.Entries))
			}
			if recPage.SessionHitsCount == 0 {
				t.Fatalf("Recall(%q) expected session_hits_count > 0", tc.query)
			}

			// 2. SessionSearch must hit the matching session turn.
			sp, err := svc.SessionSearchCached(h, cfg, SessionSearchOptions{Query: tc.query, Limit: 5}, true)
			if err != nil {
				t.Fatalf("SessionSearch failed: %v", err)
			}
			foundSess := false
			for _, hit := range sp.Hits {
				if hit.SessionID == sessIDs[tc.name] {
					foundSess = true
				}
			}
			if !foundSess {
				t.Fatalf("SessionSearch(%q) missed session %s; hits=%+v", tc.query, sessIDs[tc.name], sp.Hits)
			}

			// 3. Associate must pull Entry 1 (hop=1) AND hop=2 bridged Entry 2!
			assoc, err := svc.Associate(ctx, h, cfg, AssociateOptions{
				Cues:        []string{tc.query},
				Limit:       10,
				BudgetBytes: 4096,
			}, true)
			if err != nil {
				t.Fatalf("Associate(%q) failed: %v", tc.query, err)
			}
			if assoc.Quiet {
				t.Fatalf("Associate(%q) unexpectedly quiet", tc.query)
			}
			gotE1, gotE2 := false, false
			for _, it := range assoc.Items {
				if it.Kind == "entry" && it.ID == entryIDs[tc.name] {
					gotE1 = true
				}
				if it.Kind == "entry" && it.ID == hop2IDs[tc.name] {
					gotE2 = true
				}
			}
			if !gotE1 {
				t.Fatalf("Associate(%q) missed primary entry %s:\n%s", tc.query, entryIDs[tc.name], assoc.Text)
			}
			if !gotE2 {
				t.Fatalf("Associate(%q) missed hop-2 bridged entry %s:\n%s", tc.query, hop2IDs[tc.name], assoc.Text)
			}

			// 4. Unrelated query in the same script must strictly stay quiet: true!
			qRes, err := svc.Associate(ctx, h, cfg, AssociateOptions{Cues: []string{tc.noiseQuery}}, true)
			if err != nil {
				t.Fatalf("Associate noise(%q) error: %v", tc.noiseQuery, err)
			}
			if !qRes.Quiet || len(qRes.Items) != 0 {
				t.Fatalf("quiet gate breached for %s noise %q: quiet=%v items=%+v", tc.name, tc.noiseQuery, qRes.Quiet, qRes.Items)
			}
		})
	}

	// Extra diacritic queries (French & Vietnamese) on the same ledger.
	for _, extraQ := range []string{"café mémoire", "tiếng việt", "字體切換"} {
		res, err := svc.Associate(ctx, h, cfg, AssociateOptions{Cues: []string{extraQ}}, true)
		if err != nil || res.Quiet || len(res.Items) == 0 {
			t.Fatalf("Associate(%q) expected hit, got quiet=%v items=%d err=%v", extraQ, res.Quiet, len(res.Items), err)
		}
		if res.IndexVersion != WorldIndexVersion {
			t.Fatalf("unexpected index version: %s (want %s)", res.IndexVersion, WorldIndexVersion)
		}
	}
}
