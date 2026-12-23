//! Keyboard focus ring for the app's custom-painted buttons.

use eframe::egui::{self, Color32, CornerRadius, Stroke, StrokeKind};

/// Space between a button and its ring. It shows the surface behind the button, so the ring
/// stands out from the button's own fill.
const GAP: u8 = 1;
/// Ring thickness. Together with `GAP` it has to stay below 4 px: the header buttons are 4 px
/// apart, and the eye button is 4 px from the edge of its password field.
const WIDTH: f32 = 2.0;

/// Draws a ring around a button painted with corners of `corner_radius` while the button has
/// keyboard focus.
///
/// egui gives a button focus when it is reached with the keyboard (or by assistive technology),
/// not when it is clicked, so using the mouse does not leave a ring behind.
pub(super) fn paint_focus_ring(
    ui: &egui::Ui,
    response: &egui::Response,
    corner_radius: u8,
    color: Color32,
) {
    if response.has_focus() {
        ui.painter().rect_stroke(
            response.rect.expand(f32::from(GAP)),
            CornerRadius::same(corner_radius + GAP),
            Stroke::new(WIDTH, color),
            StrokeKind::Outside,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{composite_over, contrast_ratio};
    use super::super::{
        GuiOptions, PreviewMode, ThemeOverride, WdPalette, WdUnlockerApp, CONFIRM_PW_INPUT_ID_KEY,
        CURRENT_PW_INPUT_ID_KEY, HINT_INPUT_ID_KEY, NEW_PW_INPUT_ID_KEY, PW_INPUT_ID_KEY,
    };
    use super::*;
    use eframe::egui::epaint::{ClippedShape, RectShape};
    use eframe::egui::{Event, Id, Key, Modifiers, PointerButton, Pos2, Rect, Shape, Vec2};

    /// Minimum contrast of a focus indicator (WCAG 2.1, 1.4.11 Non-text Contrast).
    const MIN_CONTRAST: f32 = 3.0;

    /// The whole app in preview mode, run one frame at a time.
    struct Harness {
        ctx: egui::Context,
        app: WdUnlockerApp,
        shapes: Vec<ClippedShape>,
    }

    impl Harness {
        fn new(preview: PreviewMode, theme: ThemeOverride) -> Self {
            let ctx = egui::Context::default();
            let opts = GuiOptions {
                screenshot_path: None,
                preview: Some(preview),
                theme: Some(theme),
            };
            let cc = eframe::CreationContext::_new_kittest(ctx.clone());
            let app = WdUnlockerApp::new(&cc, opts, None);
            let mut harness = Self {
                ctx,
                app,
                shapes: Vec::new(),
            };
            // Enough frames for the About dialog to finish fading in.
            for _ in 0..20 {
                harness.frame(vec![]);
            }
            harness
        }

        fn window() -> Rect {
            Rect::from_min_size(Pos2::ZERO, Vec2::new(520.0, 580.0))
        }

        fn frame(&mut self, events: Vec<Event>) {
            let raw = egui::RawInput {
                screen_rect: Some(Self::window()),
                events,
                ..Default::default()
            };
            let mut frame = eframe::Frame::_new_kittest();
            let output = self.ctx.run(raw, |ctx| {
                eframe::App::update(&mut self.app, ctx, &mut frame);
            });
            self.shapes = output.shapes;
        }

        /// Presses Tab, then runs two more frames: password fields change size slightly when
        /// they lose focus, and `read_response` may return positions from the frame before
        /// the last one.
        fn tab(&mut self) {
            self.frame(vec![Event::Key {
                key: Key::Tab,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::NONE,
            }]);
            self.frame(vec![]);
            self.frame(vec![]);
        }

        fn click(&mut self, pos: Pos2) {
            self.frame(vec![Event::PointerMoved(pos)]);
            for pressed in [true, false] {
                self.frame(vec![Event::PointerButton {
                    pos,
                    button: PointerButton::Primary,
                    pressed,
                    modifiers: Modifiers::NONE,
                }]);
            }
            self.frame(vec![]);
        }

        fn focused(&self) -> Option<Id> {
            self.ctx.memory(|m| m.focused())
        }

        /// The rectangle of the focused widget, if it is a button or link that the app has to
        /// draw a ring for: anything clickable, except the text fields (which have their own
        /// focus border) and widgets that egui outlines.
        fn focused_button(&self) -> Option<Rect> {
            let id = self.focused()?;
            let response = self.ctx.read_response(id)?;
            let is_text_field = [
                PW_INPUT_ID_KEY,
                CURRENT_PW_INPUT_ID_KEY,
                NEW_PW_INPUT_ID_KEY,
                CONFIRM_PW_INPUT_ID_KEY,
                HINT_INPUT_ID_KEY,
            ]
            .map(Id::new)
            .contains(&id);
            let is_button = response.sense.senses_click()
                && !is_text_field
                && !self.has_egui_focus_border(response.rect);
            is_button.then_some(response.rect)
        }

        /// Whether egui itself outlines this focused widget, as it does for the drive selector.
        fn has_egui_focus_border(&self, widget: Rect) -> bool {
            let border = self.ctx.style().visuals.widgets.active.bg_stroke;
            self.painted().iter().any(|(_, shape)| match shape {
                Shape::Rect(r) => {
                    r.stroke == border
                        && r.rect.contains_rect(widget)
                        && widget.expand(2.0).contains_rect(r.rect)
                }
                _ => false,
            })
        }

        /// Tabs through the window once and returns the rectangle of every button reached,
        /// calling `check` while each one is focused.
        fn tab_through_buttons(&mut self, mut check: impl FnMut(&Self, Rect)) -> Vec<Rect> {
            let mut seen = Vec::new();
            let mut buttons = Vec::new();
            for _ in 0..40 {
                self.tab();
                let Some(id) = self.focused() else { continue };
                if seen.contains(&id) {
                    return buttons;
                }
                seen.push(id);
                if let Some(rect) = self.focused_button() {
                    check(self, rect);
                    buttons.push(rect);
                }
            }
            panic!("Tab never came back to the first widget");
        }

        /// Every painted shape in paint order, with its clip rectangle.
        fn painted(&self) -> Vec<(Rect, &Shape)> {
            fn flatten<'a>(clip: Rect, shape: &'a Shape, out: &mut Vec<(Rect, &'a Shape)>) {
                match shape {
                    Shape::Noop => {}
                    Shape::Vec(shapes) => shapes.iter().for_each(|s| flatten(clip, s, out)),
                    shape => out.push((clip, shape)),
                }
            }
            let mut out = Vec::new();
            for clipped in &self.shapes {
                flatten(clipped.clip_rect, &clipped.shape, &mut out);
            }
            out
        }

        /// Position in `painted()` of the rings drawn around `button`.
        fn rings_around(&self, button: Rect) -> Vec<usize> {
            let near = button.expand(6.0);
            self.painted()
                .iter()
                .enumerate()
                .filter(|(_, (_, shape))| match shape {
                    Shape::Rect(r) => {
                        r.fill == Color32::TRANSPARENT
                            && r.stroke.width > 0.0
                            && r.rect != button
                            && r.rect.contains_rect(button)
                            && near.contains_rect(r.rect)
                    }
                    _ => false,
                })
                .map(|(i, _)| i)
                .collect()
        }
    }

    /// Inner and outer edge of a rectangle's stroke.
    fn stroke_edges(r: &RectShape) -> (Rect, Rect) {
        let w = r.stroke.width;
        match r.stroke_kind {
            StrokeKind::Inside => (r.rect.shrink(w), r.rect),
            StrokeKind::Middle => (r.rect.shrink(w * 0.5), r.rect.expand(w * 0.5)),
            StrokeKind::Outside => (r.rect, r.rect.expand(w)),
        }
    }

    /// Checks that the focused `button` has one ring that is wholly visible, touches nothing
    /// else, and contrasts with what is painted under and around it.
    fn assert_visible_ring(gui: &Harness, button: Rect, context: &str) {
        let rings = gui.rings_around(button);
        assert_eq!(rings.len(), 1, "{context}: focus rings around {button:?}");
        let painted = gui.painted();
        let (clip, Shape::Rect(ring)) = painted[rings[0]] else {
            unreachable!("rings_around only returns rectangles");
        };
        let (inner, outer) = stroke_edges(ring);
        assert!(ring.stroke.width >= 2.0, "{context}: the ring is too thin");
        assert!(
            inner.contains_rect(button.expand(1.0)),
            "{context}: the ring {inner:?} touches the button {button:?}"
        );
        assert!(
            clip.contains_rect(outer) && Harness::window().contains_rect(outer),
            "{context}: the ring {outer:?} is cut off by {clip:?} or the window edge"
        );

        // Every other shape must be behind the whole ring (a surface), within its inner edge
        // (the button), or away from it (neighbours), unless a surface hides it.
        let mut surface = Color32::TRANSPARENT;
        let mut button_fill = None;
        let mut across = Vec::new();
        for (i, (clip, shape)) in painted.iter().enumerate() {
            let bounds = shape.visual_bounding_rect().intersect(*clip);
            if let Shape::Rect(r) = shape {
                if r.rect == button && r.fill != Color32::TRANSPARENT {
                    button_fill = Some(r.fill);
                }
            }
            if i == rings[0] || !bounds.intersects(outer) || inner.contains_rect(bounds) {
                continue;
            }
            match shape {
                Shape::Rect(r) if stroke_edges(r).0.contains_rect(outer) => {
                    assert!(
                        i < rings[0] || r.fill == Color32::TRANSPARENT,
                        "{context}: the ring is painted over"
                    );
                    if r.fill.is_opaque() {
                        across.clear();
                    }
                    surface = composite_over(r.fill, surface);
                }
                shape => across.push(shape),
            }
        }
        assert!(
            across.is_empty(),
            "{context}: painted across the ring: {across:?}"
        );
        // The gap puts the surface on both sides of the ring. The button's own fill counts too,
        // so that seeing the ring does not depend on a 1 px gap.
        for neighbour in [Some(surface), button_fill].into_iter().flatten() {
            let ratio = contrast_ratio(ring.stroke.color, neighbour);
            assert!(
                ratio >= MIN_CONTRAST,
                "{context}: the ring has {ratio:.2}:1 contrast with {neighbour:?} next to it"
            );
        }
    }

    #[test]
    fn every_button_shows_a_visible_ring_when_reached_with_tab() {
        for (preview, expected_buttons) in [
            // The header's About, Refresh, Minimize and Close, plus the buttons listed.
            (PreviewMode::Locked, 4 + 1), // eye (Unlock is disabled)
            (PreviewMode::LockedFilled, 4 + 2), // eye, Unlock Drive
            (PreviewMode::LockedError, 4 + 2),
            (PreviewMode::Unlocked, 4 + 4), // Open, Done, Change, Remove
            (PreviewMode::UnlockedWarning, 4 + 4),
            (PreviewMode::NoLock, 4 + 3),          // Open, Done, Set
            (PreviewMode::SetPassword, 4 + 3),     // eye, Cancel, Set
            (PreviewMode::ChangePassword, 4 + 3),  // eye, Cancel, Change
            (PreviewMode::DisablePassword, 4 + 3), // eye, Cancel, Remove
            (PreviewMode::Blocked, 4 + 1),         // Check Again
            (PreviewMode::Empty, 4 + 1),           // Scan for WD Drives
            (PreviewMode::About, 2),               // the dialog's link and Close
        ] {
            for theme in [ThemeOverride::Dark, ThemeOverride::Light] {
                let context = format!("{preview:?} ({theme:?})");
                let mut gui = Harness::new(preview, theme);
                let buttons = gui.tab_through_buttons(|gui, button| {
                    assert_visible_ring(gui, button, &context);
                });
                assert_eq!(buttons.len(), expected_buttons, "{context}: {buttons:?}");
            }
        }
    }

    #[test]
    fn a_mouse_click_leaves_no_ring() {
        let mut gui = Harness::new(PreviewMode::LockedFilled, ThemeOverride::Dark);
        let buttons = gui.tab_through_buttons(|_, _| {});
        let mut gui = Harness::new(PreviewMode::LockedFilled, ThemeOverride::Dark);
        let mut opened_about = false;
        for button in buttons {
            gui.click(button.center());
            opened_about |= std::mem::take(&mut gui.app.show_about);
            gui.frame(vec![]);
            assert!(
                gui.rings_around(button).is_empty(),
                "ring after clicking {button:?}"
            );
        }
        assert!(opened_about && gui.app.show_password, "the clicks landed");
    }

    #[test]
    fn ring_colors_contrast_with_every_surface_and_button_fill() {
        for dark in [false, true] {
            let p = WdPalette::for_mode(dark);
            for (surface_name, ring, surface) in [
                ("header", p.header_fg, p.header_bg),
                ("window", p.focus_ring, p.bg),
                ("About dialog", p.focus_ring, p.card_bg),
                ("password field", p.focus_ring, p.input_bg),
                ("primary button", p.focus_ring, p.wd_blue),
                ("hovered primary button", p.focus_ring, p.wd_blue_hover),
                ("secondary button", p.focus_ring, p.secondary_bg),
                ("hovered secondary button", p.focus_ring, p.secondary_hover),
            ] {
                let ratio = contrast_ratio(ring, surface);
                assert!(
                    ratio >= MIN_CONTRAST,
                    "ring on {surface_name} (dark={dark}) is {ratio:.2}:1"
                );
            }
        }
    }
}
