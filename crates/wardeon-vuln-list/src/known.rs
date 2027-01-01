// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What is known of vulnerabilities apart from where they are: which ones
//! attackers use, as CISA lists them, and how likely they are to, as EPSS
//! says.

use std::collections::HashMap;

use wardeon_detect::json::{self, Spare, Value};
use wardeon_vuln::Cve;

/// Those attackers use, and whether for ransom, from CISA's
/// `known_exploited_vulnerabilities.json`.
pub fn exploited(text: &str) -> Result<HashMap<Cve, bool>, String> {
    let (mut all, mut list) = (HashMap::new(), None);
    let broken = |b: json::Broken| format!("{} at byte {}", b.what, b.at);
    let mut spare = Spare::default();
    json::object(text, true, &mut spare, |name, value| {
        if let ("vulnerabilities", Value::Raw(raw)) = (name, value) {
            list = Some(raw);
        }
    })
    .map_err(broken)?;
    for item in json::items(list.ok_or("it has no vulnerabilities")?) {
        let (mut cve, mut ransom) = (None, false);
        json::object(
            item.map_err(broken)?,
            true,
            &mut spare,
            |name, value| match (name, value) {
                ("cveID", Value::Text(id)) => cve = id.trim().parse::<Cve>().ok(),
                ("knownRansomwareCampaignUse", Value::Text(used)) => ransom = used == "Known",
                _ => {}
            },
        )
        .map_err(broken)?;
        if let Some(cve) = cve {
            all.insert(cve, ransom);
        }
    }
    Ok(all)
}

/// How likely each is used in the next 30 days, of 10,000, from
/// `epss_scores-current.csv`.
pub fn likely(text: &str) -> Result<HashMap<Cve, u16>, String> {
    let mut lines = text.lines().filter(|l| !l.starts_with('#'));
    if !lines.next().is_some_and(|l| l.starts_with("cve,epss")) {
        return Err("it does not begin with cve,epss".into());
    }
    let mut all = HashMap::new();
    for line in lines {
        let mut parts = line.split(',');
        let (cve, share) = (parts.next(), parts.next());
        let cve = cve.and_then(|c| c.parse::<Cve>().ok());
        let share = share.and_then(|s| s.parse::<f64>().ok());
        let (Some(cve), Some(share @ 0.0..=1.0)) = (cve, share) else {
            return Err(format!("{line:?} makes no sense"));
        };
        // What is said to be unlikely is not what nothing is said of.
        all.insert(cve, ((share * 10_000.0).round() as u16).max(1));
    }
    Ok(all)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn cve(name: &str) -> Cve {
        name.parse().unwrap()
    }

    #[test]
    fn those_attackers_use() {
        let text = r#"{"title": "CISA Catalog", "count": 2, "vulnerabilities": [
            {"cveID": "CVE-2021-44228", "vendorProject": "Apache", "cwes": ["CWE-20"],
             "knownRansomwareCampaignUse": "Known", "notes": ""},
            {"cveID": "CVE-2024-3094 ", "knownRansomwareCampaignUse": "Unknown"}]}"#;
        let all = exploited(text).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all.get(&cve("CVE-2021-44228")), Some(&true));
        assert_eq!(all.get(&cve("CVE-2024-3094")), Some(&false));
        for odd in ["", "<html>", "{}", r#"{"vulnerabilities": [{"cveID": "#] {
            assert!(exploited(odd).is_err(), "{odd}");
        }
    }

    #[test]
    fn how_likely_it_is() {
        let text = "#model_version:v2025.03.14,score_date:2026-12-31T00:00:00+0000\n\
                    cve,epss,percentile\n\
                    CVE-2021-44228,0.94358,0.99956\n\
                    CVE-1999-0001,0.00002,0.1\n";
        let all = likely(text).unwrap();
        assert_eq!(all.get(&cve("CVE-2021-44228")), Some(&9436));
        assert_eq!(all.get(&cve("CVE-1999-0001")), Some(&1));
        for odd in [
            "",
            "<html>",
            "cve,epss,percentile\nCVE-1999-0001,1.5,0\n",
            "cve,epss,percentile\nCVE-1999-0001\n",
        ] {
            assert!(likely(odd).is_err(), "{odd}");
        }
    }
}
