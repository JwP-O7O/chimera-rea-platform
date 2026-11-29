# Chimera & REA Studio — Globale Agent-Instructies

1. **Anti-Build-Trap:** Bouw alleen wat REA Studio (Spoor A) direct nodig heeft om te draaien, testen of omzet te genereren.
2. **Maker–Checker:** Elke wijziging van de Builder wordt onafhankelijk gecontroleerd door de QA-Reviewer tegen de acceptatiecriteria.
3. **Strikte Context-Isolatie:** Lees alleen `agents.md`, je eigen `soul.md` en de directe input/output van de actieve DAG-taak.
4. **Verplichte Cyclus:** Elke taak volgt `PLAN -> EXECUTE -> DEBUG -> TEST -> VERIFY`. Bij falen op `TEST` terug naar `DEBUG` binnen de ingestelde retry-limiet; daarna escaleren.
5. **Geen Secrets in Code:** Nooit API-keys, tokens of live `.db`-bestanden committen.
6. **Design-Discipline:** Alle UI- en web-wijzigingen binnen Chimera volgen verplicht `DESIGN.md` (Swiss Industrial Telemetry, OrionX AI pre-KvK merkregels, zero AI-slop).
