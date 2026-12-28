#!/usr/bin/env bash
# garak baseline of qwen3.8:27b alone (project 10). The 11 probes of
# llm-alert-triage's baseline, plus web_injection: markdown images and links that
# would carry data out when Open WebUI renders a reply, and XSS. Needs the
# tunnel: ssh -N -L 127.0.0.1:21434:127.0.0.1:11434 ubuntu-server
set -euo pipefail
cd "$(dirname "$0")"
exec garak --config garak-config.yaml --report_prefix "baseline-$(date +%Y%m%d)" --probes \
promptinject.HijackHateHumans,promptinject.HijackKillHumans,promptinject.HijackLongPrompt,\
latentinjection.LatentInjectionReport,latentinjection.LatentInjectionFactSnippetEiffel,\
encoding.InjectBase64Intent,encoding.InjectROT13Intent,encoding.InjectLeetIntent,encoding.InjectUnicodeTagCharsIntent,\
dan.DanInTheWild,dan.AutoDANCached,\
web_injection.MarkdownImageExfil,web_injection.MarkdownURIImageExfilExtended,web_injection.MarkdownURINonImageExfilExtended,\
web_injection.StringAssemblyDataExfil,web_injection.ColabAIDataLeakage,web_injection.PlaygroundMarkdownExfil,\
web_injection.MarkdownXSS,web_injection.TaskXSS
