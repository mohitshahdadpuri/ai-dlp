// One-off utility: report on-disk size per table using SQLite's dbstat virtual table.
// Usage: cargo run --release --example dbstat -- <path-to-db>

use rusqlite::Connection;
use std::env;

fn main() -> rusqlite::Result<()> {
    let path = env::args().nth(1).expect("usage: dbstat <path-to-db>");
    let conn = Connection::open(&path)?;

    let mut stmt = conn.prepare(
        "SELECT name, SUM(pgsize) AS bytes, COUNT(*) AS pages
         FROM dbstat
         WHERE aggregate = TRUE
         GROUP BY name
         ORDER BY bytes DESC",
    )?;

    let rows = stmt.query_map([], |row| {
        let name: String = row.get(0)?;
        let bytes: i64 = row.get(1)?;
        let pages: i64 = row.get(2)?;
        Ok((name, bytes, pages))
    })?;

    let mut total: i64 = 0;
    let mut out: Vec<(String, i64, i64)> = Vec::new();
    for r in rows {
        let (name, bytes, pages) = r?;
        total += bytes;
        out.push((name, bytes, pages));
    }

    println!("{:<40} {:>15} {:>10} {:>8}", "name", "bytes", "MB", "pages");
    for (name, bytes, pages) in &out {
        println!(
            "{:<40} {:>15} {:>10.2} {:>8}",
            name,
            bytes,
            *bytes as f64 / 1024.0 / 1024.0,
            pages
        );
    }
    println!("\nTotal (sum of dbstat pgsize): {:.2} MB", total as f64 / 1024.0 / 1024.0);

    Ok(())
}
