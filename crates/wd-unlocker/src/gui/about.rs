//! About dialog: the app's name, version, unofficial status, and project link.

use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Stroke, Vec2};

use super::{bold_font, mono_font, paint_focus_ring, regular_font, secondary_button, WdPalette};
use crate::VERSION;

/// The app's display name. It names the drives the app works with: the app itself is not
/// Western Digital software.
pub(super) const APP_NAME: &str = "Disk Unlocker for Western Digital";
pub(super) const PROJECT_URL: &str = "https://github.com/gautamchauhan/wd-unlocker";
const PROJECT_LINK_TEXT: &str = "github.com/gautamchauhan/wd-unlocker";
const SUMMARY: &str =
    "Unlocks Western Digital hardware-encrypted drives on Linux without root access.";
const UNOFFICIAL_NOTICE: &str = "This app is an independent open-source project. It is not \
    affiliated with, endorsed by, or sponsored by Western Digital Corporation. \u{201C}Western \
    Digital\u{201D}, \u{201C}WD\u{201D}, \u{201C}My Passport\u{201D}, and \u{201C}My Book\u{201D} \
    are trademarks of Western Digital Corporation.";
const DIALOG_WIDTH: f32 = 340.0;
/// Matches the main window's rounded corners.
const WINDOW_CORNER_RADIUS: CornerRadius = CornerRadius::same(14);

/// Uploads the app's shield-and-padlock icon as a texture, for the header and this dialog.
pub(super) fn load_app_logo(ctx: &egui::Context) -> egui::TextureHandle {
    let icon = super::build_app_icon();
    let size = [icon.width as usize, icon.height as usize];
    let image = egui::ColorImage::from_rgba_unmultiplied(size, &icon.rgba);
    // Mipmaps keep the 128 px icon smooth when it is drawn at header size.
    let options = egui::TextureOptions::LINEAR.with_mipmap_mode(Some(egui::TextureFilter::Linear));
    ctx.load_texture("app-logo", image, options)
}

/// Closes the About dialog when Escape is pressed. Call it before drawing the rest of the UI:
/// it consumes the key, so a password panel underneath (which cancels on Escape and clears its
/// fields) does not also react to it.
pub(super) fn close_about_on_escape(ctx: &egui::Context, show_about: &mut bool) {
    if *show_about && ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape)) {
        *show_about = false;
    }
}

/// Shows the About dialog over the window. Returns `true` when the user closes it with the
/// Close button, Escape, or a click outside the dialog.
pub(super) fn show_about_dialog(
    ctx: &egui::Context,
    palette: &WdPalette,
    logo: &egui::TextureHandle,
) -> bool {
    let frame = egui::Frame::new()
        .fill(palette.card_bg)
        .stroke(Stroke::new(1.0_f32, palette.card_border))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(Margin::same(22));
    // Dim the window behind the dialog. The window has rounded, transparent corners, so the
    // dimming is drawn rounded too instead of using the modal's square backdrop.
    let dim = Color32::from_black_alpha(if palette.dark { 160 } else { 110 });
    ctx.layer_painter(egui::LayerId::new(
        egui::Order::Middle,
        egui::Id::new("about_dialog_dim"),
    ))
    .rect_filled(ctx.screen_rect(), WINDOW_CORNER_RADIUS, dim);

    let modal = egui::Modal::new(egui::Id::new("about_dialog"))
        .frame(frame)
        .backdrop_color(Color32::TRANSPARENT)
        .show(ctx, |ui| {
            ui.set_width(DIALOG_WIDTH);
            ui.spacing_mut().item_spacing = Vec2::ZERO;

            ui.horizontal(|ui| {
                ui.add(egui::Image::new((logo.id(), Vec2::splat(52.0))));
                ui.add_space(14.0);
                ui.vertical(|ui| {
                    ui.add_space(7.0);
                    ui.label(
                        RichText::new(APP_NAME)
                            .font(bold_font(15.0))
                            .color(palette.text_primary),
                    );
                    ui.add_space(5.0);
                    ui.label(
                        RichText::new(format!("Version {VERSION}"))
                            .font(mono_font(11.0))
                            .color(palette.text_secondary),
                    );
                });
            });

            ui.add_space(16.0);
            ui.add(
                egui::Label::new(
                    RichText::new(SUMMARY)
                        .font(regular_font(12.5))
                        .color(palette.text_secondary),
                )
                .wrap(),
            );

            ui.add_space(14.0);
            egui::Frame::new()
                .fill(palette.recessed_bg)
                .stroke(Stroke::new(1.0_f32, palette.card_border))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::same(12))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new("Unofficial community project")
                            .font(bold_font(12.0))
                            .color(palette.text_primary),
                    );
                    ui.add_space(5.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(UNOFFICIAL_NOTICE)
                                .font(regular_font(11.5))
                                .color(palette.text_secondary),
                        )
                        .wrap(),
                    );
                });

            ui.add_space(16.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Project")
                        .font(regular_font(12.0))
                        .color(palette.text_secondary),
                );
                ui.add_space(8.0);
                let link_color = if palette.dark {
                    palette.info
                } else {
                    palette.wd_blue
                };
                // The app overrides the text color, so the link text needs an explicit color;
                // the visuals color is used for the hover underline.
                ui.visuals_mut().hyperlink_color = link_color;
                let link = ui.hyperlink_to(
                    RichText::new(PROJECT_LINK_TEXT)
                        .font(regular_font(12.0))
                        .color(link_color),
                    PROJECT_URL,
                );
                paint_focus_ring(ui, &link, 2, palette.focus_ring);
            });
            ui.add_space(6.0);
            ui.label(
                RichText::new("Free and open source under the MIT License.")
                    .font(regular_font(12.0))
                    .color(palette.text_secondary),
            );

            ui.add_space(20.0);
            secondary_button(ui, "Close", true, DIALOG_WIDTH, palette).clicked()
        });
    modal.inner || modal.should_close()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::{native_options, setup_fonts, WdPalette};
    use crate::VERSION;
    use eframe::egui::{self, Pos2, Rect, Vec2};

    fn collect_texts(shape: &egui::Shape, out: &mut Vec<(String, Rect)>) {
        match shape {
            egui::Shape::Text(text) => out.push((
                text.galley.text().to_string(),
                text.galley.rect.translate(text.pos.to_vec2()),
            )),
            egui::Shape::Vec(shapes) => shapes.iter().for_each(|s| collect_texts(s, out)),
            _ => {}
        }
    }

    fn rendered_texts(output: &egui::FullOutput) -> Vec<(String, Rect)> {
        let mut out = Vec::new();
        for clipped in &output.shapes {
            collect_texts(&clipped.shape, &mut out);
        }
        out
    }

    fn text_center(output: &egui::FullOutput, needle: &str) -> Pos2 {
        rendered_texts(output)
            .into_iter()
            .find(|(text, _)| text == needle)
            .map(|(_, rect)| rect.center())
            .unwrap_or_else(|| panic!("{needle:?} is not rendered"))
    }

    fn about_frame(
        ctx: &egui::Context,
        logo: &egui::TextureHandle,
        events: Vec<egui::Event>,
    ) -> (bool, egui::FullOutput) {
        let raw = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(520.0, 580.0))),
            events,
            ..Default::default()
        };
        let mut close = false;
        let output = ctx.run(raw, |ctx| {
            close = show_about_dialog(ctx, &WdPalette::for_mode(true), logo);
        });
        (close, output)
    }

    /// Opens the About dialog and runs frames until its first layout pass is done.
    fn open_about(ctx: &egui::Context) -> (egui::TextureHandle, egui::FullOutput) {
        setup_fonts(ctx);
        let logo = load_app_logo(ctx);
        about_frame(ctx, &logo, vec![]);
        let (close, output) = about_frame(ctx, &logo, vec![]);
        assert!(!close);
        (logo, output)
    }

    fn click(
        ctx: &egui::Context,
        logo: &egui::TextureHandle,
        pos: Pos2,
    ) -> (bool, egui::FullOutput) {
        let button = |pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        let mut close = false;
        for event in [egui::Event::PointerMoved(pos), button(true)] {
            close |= about_frame(ctx, logo, vec![event]).0;
        }
        let (released_close, output) = about_frame(ctx, logo, vec![button(false)]);
        (close || released_close, output)
    }

    #[test]
    fn about_dialog_says_the_app_is_unofficial() {
        let ctx = egui::Context::default();
        let (_, output) = open_about(&ctx);
        let text: Vec<String> = rendered_texts(&output)
            .into_iter()
            .map(|(t, _)| t)
            .collect();
        let text = text.join("\n");

        assert!(text.contains(APP_NAME), "{text}");
        assert!(text.contains(&format!("Version {VERSION}")), "{text}");
        assert!(text.contains("Unofficial community project"), "{text}");
        assert!(
            text.contains(
                "not affiliated with, endorsed by, or sponsored by Western Digital Corporation"
            ),
            "{text}"
        );
        assert!(
            text.contains("are trademarks of Western Digital Corporation"),
            "{text}"
        );
    }

    #[test]
    fn about_dialog_project_link_opens_the_repository() {
        let ctx = egui::Context::default();
        let (logo, output) = open_about(&ctx);

        let link = text_center(&output, PROJECT_LINK_TEXT);
        let (close, output) = click(&ctx, &logo, link);

        assert!(!close, "following the link keeps the dialog open");
        let opened: Vec<&str> = output
            .platform_output
            .commands
            .iter()
            .filter_map(|command| match command {
                egui::OutputCommand::OpenUrl(open) => Some(open.url.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(opened, [PROJECT_URL]);
    }

    #[test]
    fn about_dialog_closes_from_its_button_and_from_escape() {
        let ctx = egui::Context::default();
        let (logo, output) = open_about(&ctx);
        let (close, _) = click(&ctx, &logo, text_center(&output, "Close"));
        assert!(close, "Close button");

        let ctx = egui::Context::default();
        let (logo, _) = open_about(&ctx);
        let escape = egui::Event::Key {
            key: egui::Key::Escape,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        };
        let (close, _) = about_frame(&ctx, &logo, vec![escape]);
        assert!(close, "Escape");
    }

    #[test]
    fn window_title_is_the_independent_app_name() {
        assert_eq!(APP_NAME, "Disk Unlocker for Western Digital");
        let options = native_options();
        assert_eq!(options.viewport.title.as_deref(), Some(APP_NAME));
        assert_eq!(options.viewport.app_id.as_deref(), Some("wd-unlocker"));
    }

    fn escape_event() -> egui::Event {
        egui::Event::Key {
            key: egui::Key::Escape,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }
    }

    /// Runs one frame with an Escape press; returns whether the UI after
    /// `close_about_on_escape` still sees that Escape.
    fn escape_frame(show_about: &mut bool) -> bool {
        let ctx = egui::Context::default();
        let raw = egui::RawInput {
            events: vec![escape_event()],
            ..Default::default()
        };
        let mut seen_below = false;
        let _ = ctx.run(raw, |ctx| {
            close_about_on_escape(ctx, show_about);
            seen_below = ctx.input(|i| i.key_pressed(egui::Key::Escape));
        });
        seen_below
    }

    #[test]
    fn escape_closes_the_about_dialog_without_reaching_the_panel_below() {
        let mut show_about = true;
        assert!(!escape_frame(&mut show_about), "panel below saw Escape");
        assert!(!show_about);

        let mut show_about = false;
        assert!(
            escape_frame(&mut show_about),
            "Escape is left for the panels"
        );
        assert!(!show_about);
    }

    /// Runs the whole app (in preview mode, so no hardware, D-Bus or single-instance lock)
    /// for one frame per call.
    struct AppHarness {
        ctx: egui::Context,
        app: crate::gui::WdUnlockerApp,
    }

    impl AppHarness {
        fn new(preview: crate::gui::PreviewMode) -> Self {
            let ctx = egui::Context::default();
            let opts = crate::gui::GuiOptions {
                screenshot_path: None,
                preview: Some(preview),
                theme: Some(crate::gui::ThemeOverride::Dark),
            };
            let cc = eframe::CreationContext::_new_kittest(ctx.clone());
            let app = crate::gui::WdUnlockerApp::new(&cc, opts, None);
            Self { ctx, app }
        }

        fn frame(&mut self, events: Vec<egui::Event>) {
            let raw = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(520.0, 580.0))),
                events,
                ..Default::default()
            };
            let mut frame = eframe::Frame::_new_kittest();
            let _ = self.ctx.run(raw, |ctx| {
                eframe::App::update(&mut self.app, ctx, &mut frame)
            });
        }
    }

    #[test]
    fn escape_over_a_password_panel_closes_only_the_about_dialog() {
        let mut harness = AppHarness::new(crate::gui::PreviewMode::SetPassword);
        harness.app.show_about = true;
        harness.frame(vec![]);
        harness.frame(vec![]);

        harness.frame(vec![escape_event()]);
        harness.frame(vec![]);

        let app = &harness.app;
        assert!(!app.show_about, "About is closed");
        assert!(
            app.active_panel == crate::gui::ActivePanel::SetPassword,
            "the Set Password panel is still open"
        );
        assert_eq!(&*app.new_password, "preview-pass", "typed password is kept");
        assert_eq!(&*app.confirm_password, "preview-pass");
    }
}
