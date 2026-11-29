use super::*;

#[test]
fn fill_and_copy_preserve_neighbouring_bytes() {
    let mut destination = [0; 8];
    fill(&mut destination, 238).unwrap();
    let upload = [10, 11, 12, 13, 14, 15, 16, 17];
    copy(&upload[2..6], &mut destination[1..5]).unwrap();
    assert_eq!(destination, [238, 12, 13, 14, 15, 238, 238, 238]);

    let (from, to) = destination.split_at_mut(4);
    copy(from, to).unwrap();
    assert_eq!(destination, [238, 12, 13, 14, 238, 12, 13, 14]);
}

#[test]
fn rejected_transfers_do_not_write() {
    let mut dest = [19; 2];
    assert_eq!(copy(&[1], &mut dest), Err(Error::LengthMismatch));
    assert_eq!(copy(&[], &mut dest), Err(Error::Empty));
    assert_eq!(fill(&mut [], 0), Err(Error::Empty));
    assert_eq!(dest, [19; 2]);
    assert_eq!(check_count(MAX_BYTES, MAX_BYTES), Ok(()));
    assert_eq!(check_count(MAX_BYTES + 1, MAX_BYTES), Err(Error::Limit));
}

#[test]
fn opaque_rectangles_preserve_padding_and_encode_surface_format() {
    let rect = Rect {
        x: 1,
        y: 0,
        width: 2,
        height: 2,
    };
    let color = Color {
        red: 255,
        green: 42,
        blue: 3,
    };
    for (format, expected) in [
        (SurfaceFormat::Rgba8Srgb, [255, 42, 3, 255]),
        (SurfaceFormat::Bgra8Srgb, [3, 42, 255, 255]),
    ] {
        let mut pixels = [19; 40];
        let mut image = ImageMut::new(&mut pixels, 4, 2, 20, format).unwrap();
        image.replace_opaque(rect, color).unwrap();
        for row in pixels.chunks_exact(20) {
            assert_eq!(row[..4], [19; 4]);
            assert_eq!(row[4..8], expected);
            assert_eq!(row[8..12], expected);
            assert_eq!(row[12..], [19; 8]);
        }
    }
}

#[test]
fn invalid_layout_and_rectangles_are_rejected_before_mutation() {
    let rgba = SurfaceFormat::Rgba8Srgb;
    let mut pixels = [19; 16];
    for (width, height, stride) in [
        (2, 1, 12),
        (5, 1, 16),
        (1, 2, 7),
        (0, 1, 16),
        (4, u32::MAX, 16),
    ] {
        assert!(ImageMut::new(&mut pixels, width, height, stride, rgba).is_err());
    }
    let mut image = ImageMut::new(&mut pixels, 2, 2, 8, rgba).unwrap();
    let color = Color {
        red: 1,
        green: 2,
        blue: 3,
    };
    for (x, y, width, height) in [
        (0, 0, 0, 1),
        (1, 0, 2, 1),
        (0, 1, 1, 2),
        (u32::MAX, 0, 2, 1),
    ] {
        assert!(
            image
                .replace_opaque(
                    Rect {
                        x,
                        y,
                        width,
                        height
                    },
                    color
                )
                .is_err()
        );
    }
    assert_eq!(pixels, [19; 16]);
}

#[test]
fn fixed_compute_is_bounded_and_wraps() {
    let mut result = [7; 4];
    increment_u32(&[0, 1, 41, u32::MAX], &mut result).unwrap();
    assert_eq!(result, [1, 2, 42, 0]);
    assert_eq!(increment_u32(&[1], &mut result), Err(Error::LengthMismatch));
    assert_eq!(increment_u32(&[], &mut result), Err(Error::Empty));
    assert_eq!(
        increment_u32(&[1; MAX_INVOCATIONS + 1], &mut result),
        Err(Error::Limit)
    );
    assert_eq!(result, [1, 2, 42, 0]);
}
