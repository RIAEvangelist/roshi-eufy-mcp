(() => {
  const SUPPORTED = ["en", "es", "fr", "de", "pt", "zh-Hans", "ja", "ko", "hi", "ar"];
  const STRINGS = {
    en: {
      brand: "Roshi's Eufy MCP",
      nav_home: "Overview",
      nav_caps: "Correlator & Cameras",
      nav_sec: "Custody & Security",
      nav_setup: "Setup & CLI",
      hero_pill: "Home-Testable Safe Vault | AES-256-GCM + SHA-256",
      hero_title: "Local Eufy & Camera Evidence Vault with Contemporaneous AI Reasoning",
      hero_sub: "Preserve Eufy clips, RTSP frames, and companion Google Camera snapshots non-destructively, correlate events with matching photos, person IDs, and transcripts, and export SHA-256 forensic reports.",
    },
    es: {
      brand: "Eufy MCP de Roshi",
      nav_home: "Resumen",
      nav_caps: "Correlador y Camaras",
      nav_sec: "Custodia y Seguridad",
      nav_setup: "Instalacion y CLI",
      hero_pill: "Boveda Segura Local | AES-256-GCM + SHA-256",
      hero_title: "Boveda Local de Camaras Eufy con Razonamiento Contemporaneo",
      hero_sub: "Preserva clips Eufy y capturas locales sin borrado remoto, correlaciona fotos, personas y transcripciones, y exporta informes SHA-256.",
    },
    fr: {
      brand: "Roshi Eufy MCP",
      nav_home: "Apercu",
      nav_caps: "Correlateur & Cameras",
      nav_sec: "Garde & Securite",
      nav_setup: "Installation & CLI",
      hero_pill: "Coffre Local Testable | AES-256-GCM + SHA-256",
      hero_title: "Coffre-Fort Local Eufy avec Raisonnement Contemporain",
      hero_sub: "Preservez clips Eufy et captures locales, correlez photos, identites et transcriptions, et exportez des rapports SHA-256.",
    },
    de: {
      brand: "Roshis Eufy MCP",
      nav_home: "Uebersicht",
      nav_caps: "Korrelator & Kameras",
      nav_sec: "Beweiskette & Schutz",
      nav_setup: "Einrichtung & CLI",
      hero_pill: "Lokal Testbarer Tresor | AES-256-GCM + SHA-256",
      hero_title: "Lokaler Eufy-Beweistresor mit Zeitgleicher KI-Analyse",
      hero_sub: "Sichern Sie Eufy-Clips unveraenderlich, verknuepfen Sie Fotos, Personen-IDs und Transkripte und exportieren Sie SHA-256-Berichte.",
    },
    pt: {
      brand: "Eufy MCP da Roshi",
      nav_home: "Visao Geral",
      nav_caps: "Correlator e Cameras",
      nav_sec: "Custodia e Seguranca",
      nav_setup: "Configuracao e CLI",
      hero_pill: "Cofre Local Testavel | AES-256-GCM + SHA-256",
      hero_title: "Cofre Local Eufy com Raciocinio Contemporaneo de Evidencias",
      hero_sub: "Preserve clipes Eufy localmente, correlacione fotos, identificacoes e transcricoes e gere relatorios SHA-256 verificaveis.",
    },
    "zh-Hans": {
      brand: "Roshi Eufy 安全库 MCP",
      nav_home: "概览",
      nav_caps: "同步关联与相机",
      nav_sec: "存证与安全",
      nav_setup: "配置与命令行",
      hero_pill: "本地可测试保险库 | AES-256-GCM + SHA-256",
      hero_title: "本地 Eufy 与多相机取证保险库及同期证据关联分析",
      hero_sub: "防篡改加密保存 Eufy 录像、同时间照片、人员识别与文字记录，并导出可离线校验的 SHA-256 报告。",
    },
    ja: {
      brand: "Roshi Eufy MCP",
      nav_home: "概要",
      nav_caps: "相関分析とカメラ",
      nav_sec: "証拠保全とセキュリティ",
      nav_setup: "セットアップとCLI",
      hero_pill: "ローカル検証対応ボールト | AES-256-GCM + SHA-256",
      hero_title: "同時刻の写真・人物ID・文字起こしを統合するローカル Eufy 証拠金庫",
      hero_sub: "Eufy カメラ映像を非破壊で暗号化保存し、同期証拠の相関分析と SHA-256 検証可能レポートを生成します。",
    },
    ko: {
      brand: "Roshi Eufy MCP",
      nav_home: "개요",
      nav_caps: "상관 분석 및 카메라",
      nav_sec: "보관 및 보안",
      nav_setup: "설정 및 CLI",
      hero_pill: "로컬 홈 테스트 볼트 | AES-256-GCM + SHA-256",
      hero_title: "동시 사진·인물 ID·녹취록 AI 추론 기반 로컬 Eufy 증거 금고",
      hero_sub: "원격 삭제에도 유지되는 암호화 저장소와 SHA-256 무결성 체인, 검증 가능한 포렌식 보고서를 제공합니다.",
    },
    hi: {
      brand: "रोशी यूफ़ी MCP",
      nav_home: "सारांश",
      nav_caps: "संबद्ध विश्लेषण और कैमरे",
      nav_sec: "कस्टडी और सुरक्षा",
      nav_setup: "सेटअप और CLI",
      hero_pill: "लोकल होम-टेस्टेबल वॉल्ट | AES-256-GCM + SHA-256",
      hero_title: "समकालीन फोटो, व्यक्ति पहचान और ट्रांसक्रिप्ट तर्क के साथ स्थानीय यूफ़ी वॉल्ट",
      hero_sub: "क्लाउड से हटाए जाने के बाद भी सुरक्षित एन्क्रिप्टेड क्लिप और SHA-256 सत्यापन योग्य रिपोर्ट तैयार करें।",
    },
    ar: {
      brand: "Roshi Eufy MCP",
      nav_home: "نظرة عامة",
      nav_caps: "الربط الزمني والكاميرات",
      nav_sec: "سلسلة الحفظ والأمان",
      nav_setup: "الإعداد وواجهة الأوامر",
      hero_pill: "خزنة محلية قابلة للاختبار | AES-256-GCM + SHA-256",
      hero_title: "خزنة أدلة Eufy المحلية مع تحليل الصور والهويات والنصوص المتزامنة",
      hero_sub: "احفظ مقاطع الكاميرا بتشفير غير قابل للإتلاف عند الحذف السحابي وأنشئ تقارير موثقة بتجزئة SHA-256.",
    },
  };

  function resolveLocale(raw) {
    const clean = String(raw || "").trim();
    if (!clean) return "en";
    if (SUPPORTED.includes(clean)) return clean;
    const base = clean.toLowerCase().split("-")[0];
    if (base === "zh") return "zh-Hans";
    return SUPPORTED.find((l) => l.toLowerCase() === base) || "en";
  }

  function applyLocale(lang) {
    const loc = resolveLocale(lang);
    const dict = STRINGS[loc] || STRINGS.en;
    document.documentElement.lang = loc;
    document.documentElement.dir = loc === "ar" ? "rtl" : "ltr";
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const k = el.getAttribute("data-i18n");
      if (k && dict[k]) el.textContent = dict[k];
    });
    const sel = document.getElementById("langSelect");
    if (sel && sel.value !== loc) sel.value = loc;
    try { localStorage.setItem("roshi_eufy_locale", loc); } catch (_) {}
  }

  window.addEventListener("DOMContentLoaded", () => {
    const sel = document.getElementById("langSelect");
    if (sel) {
      sel.addEventListener("change", (e) => applyLocale(e.target.value));
    }
    let saved = "";
    try { saved = localStorage.getItem("roshi_eufy_locale") || ""; } catch (_) {}
    applyLocale(saved || navigator.language || "en");
  });
})();
