//! Writes the icon as a PNG, for the app bundle: `icon <size> <file>`.

#[path = "../src/icon.rs"]
mod icon;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let size = args.next().and_then(|s| s.to_str()?.parse().ok()).ok_or("missing size")?;
    let file = args.next().ok_or("missing file")?;
    let i = icon::shield(size);
    let format = image::ColorType::Rgba8;
    image::save_buffer(file, &i.rgba, i.width, i.height, format)?;
    Ok(())
}
