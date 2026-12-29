//! Host-side validation for staged site changes. No service or database writes.
use super::*;
use std::path::Path;

fn openssl(args: &[&str]) -> Result<Vec<u8>, ServiceError> {
    let output = Command::new("openssl").args(args).output()?;
    if !output.status.success() {
        return Err(format!(
            "OpenSSL {} failed. Check the hostname, certificate dates and key files",
            args[0]
        )
        .into());
    }
    Ok(output.stdout)
}

fn authority(file: &str) -> Result<String, ServiceError> {
    let text = fs::read_to_string(file).map_err(|_| format!("Cannot read CA file {file}"))?;
    if text.contains("PRIVATE KEY") {
        return Err(format!("Remove the private key from CA file {file}").into());
    }
    let info = openssl(&[
        "x509",
        "-in",
        file,
        "-noout",
        "-enddate",
        "-checkend",
        "86400",
    ])
    .map_err(|_| format!("CA file {file} has no certificate that is valid for a day"))?;
    let expiry = String::from_utf8_lossy(&info);
    Ok(format!(
        "{file} {}",
        expiry.lines().next().unwrap_or_default()
    ))
}

pub fn candidate(raw: &str) -> Result<super::Plan, ServiceError> {
    let geo = mirsox_agent::geo::Availability {
        country: Path::new("geoip/country.mmdb").is_file(),
        asn: Path::new("geoip/asn.mmdb").is_file(),
        ..Default::default()
    };
    compile_with(raw, geo)
}

pub fn check(file: &str, directory: &str) -> Result<(), ServiceError> {
    let raw = fs::read_to_string(file)?;
    let plan = candidate(&raw)?;
    let config: Config = toml::from_str(&raw)?;
    for site in config.sites {
        let origin = &config.origins[&site.origin];
        let cert = format!("{directory}/{}.crt", site.id);
        let key = format!("{directory}/{}.key", site.id);
        println!(
            "{}   {}   {} → {}:{}   {}   {} routes",
            site.id,
            site.host,
            site.origin,
            origin.service,
            origin.port,
            if origin.tls { "HTTPS" } else { "HTTP" },
            site.routes.len()
        );
        if origin.tls {
            println!(
                "  origin certificate name {}   {}",
                origin.tls_name(),
                match &origin.ca {
                    Some(file) => authority(&format!("{directory}/{file}"))?,
                    None => "public CA bundle".into(),
                }
            );
        }
        // Trust this leaf only for checking the name and validity dates.
        openssl(&[
            "verify",
            "-partial_chain",
            "-trusted",
            &cert,
            "-verify_hostname",
            &site.host,
            &cert,
        ])?;
        let info = openssl(&[
            "x509",
            "-in",
            &cert,
            "-noout",
            "-enddate",
            "-checkend",
            "86400",
        ])?;
        let public = openssl(&["x509", "-in", &cert, "-pubkey", "-noout"])?;
        if public != openssl(&["pkey", "-in", &key, "-passin", "pass:", "-pubout"])? {
            return Err(format!("Certificate and key differ for {}", site.id).into());
        }
        println!(
            "  {cert}   {}",
            String::from_utf8_lossy(&info)
                .lines()
                .next()
                .unwrap_or_default()
        );
    }
    println!("Validated generation {}", plan.deployment.generation);
    Ok(())
}
