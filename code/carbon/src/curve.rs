//! Points on a curve, and how to add them.
//!
//! A curve is the points (x, y) with y × y = x × x × x + a × x + b on a
//! clock of p hours. The smallest one here has 19 points and can be done
//! with a pencil. The largest has about 2^256, and runs the same code.

use std::fmt;

use crate::big::Big;
use crate::error::Error;

/// Bytes of a point on secp256k1 when it is sent: x, and one byte that
/// says which of two values y has.
pub const POINT_BYTES: usize = 33;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Point {
    /// Adding it changes nothing. It has no place in the picture.
    Zero,
    At {
        x: Big,
        y: Big,
    },
}

/// The numbers that make one curve different from another.
pub struct Curve {
    /// The clock for x and y.
    pub p: Big,
    pub a: Big,
    pub b: Big,
    /// The point where everybody starts to count.
    pub start: Point,
    /// How many steps lead from zero to zero again.
    pub steps: Big,
}

impl Curve {
    /// 19 points, for the pencil.
    pub fn tiny() -> Curve {
        let big = Big::from_u64;
        Curve {
            p: big(17),
            a: big(2),
            b: big(2),
            start: Point::At {
                x: big(5),
                y: big(1),
            },
            steps: big(19),
        }
    }

    /// The full size, with the numbers of SEC 2, section 2.4.1.
    pub fn secp256k1() -> Curve {
        // a limb is 16 hexadecimal digits, and the lowest comes first
        let big = |limbs: [u64; 4]| {
            Big::from_limbs(limbs.into_iter().rev().collect())
        };
        let ones = u64::MAX;
        Curve {
            p: big([ones, ones, ones, 0xfffffffefffffc2f]),
            a: Big::zero(),
            b: Big::from_u64(7),
            start: Point::At {
                x: big([
                    0x79be667ef9dcbbac,
                    0x55a06295ce870b07,
                    0x029bfcdb2dce28d9,
                    0x59f2815b16f81798,
                ]),
                y: big([
                    0x483ada7726a3c465,
                    0x5da4fbfc0e1108a8,
                    0xfd17b448a6855419,
                    0x9c47d08ffb10d4b8,
                ]),
            },
            steps: big([
                ones,
                0xfffffffffffffffe,
                0xbaaedce6af48a03b,
                0xbfd25e8cd0364141,
            ]),
        }
    }

    /// x × x × x + a × x + b on the clock: what y × y has to be.
    fn right_side(&self, x: &Big) -> Big {
        let cube = x.mul(x).mul_on(x, &self.p);
        cube.add(&self.a.mul(x)).add(&self.b).on(&self.p)
    }

    pub fn contains(&self, point: &Point) -> bool {
        match point {
            Point::Zero => true,
            Point::At { x, y } => {
                *x < self.p
                    && *y < self.p
                    && y.mul_on(y, &self.p) == self.right_side(x)
            }
        }
    }

    /// u - v on the clock of p hours.
    fn minus(&self, u: &Big, v: &Big) -> Big {
        u.add(&self.p).sub(v).on(&self.p)
    }

    /// The sum of two points: a line through both, and the mirror image
    /// of the third point it meets.
    pub fn add(&self, one: &Point, two: &Point) -> Point {
        let (x1, y1, x2, y2) = match (one, two) {
            (Point::Zero, other) | (other, Point::Zero) => {
                return other.clone();
            }
            (Point::At { x: x1, y: y1 }, Point::At { x: x2, y: y2 }) => {
                (x1, y1, x2, y2)
            }
        };
        // How far the line goes up, and how far to the right.
        let (up, right) = if one == two {
            let three = Big::from_u64(3);
            (three.mul(x1).mul(x1).add(&self.a), y1.add(y1))
        } else {
            (self.minus(y2, y1), self.minus(x2, x1))
        };
        // No undo number: the line goes straight up and meets no third
        // point.
        let Some(undo) = right.inverse_on(&self.p) else {
            return Point::Zero;
        };
        let slope = up.mul_on(&undo, &self.p);
        let square = slope.mul_on(&slope, &self.p);
        let x = self.minus(&self.minus(&square, x1), x2);
        let y = self.minus(&slope.mul_on(&self.minus(x1, &x), &self.p), y1);
        Point::At { x, y }
    }

    /// The point on the other side of the mirror. The two add to zero.
    pub fn mirror(&self, point: &Point) -> Point {
        match point {
            Point::Zero => Point::Zero,
            Point::At { x, y } => Point::At {
                x: x.clone(),
                y: self.minus(&Big::zero(), y),
            },
        }
    }

    /// `one` take away `two`.
    pub fn sub(&self, one: &Point, two: &Point) -> Point {
        self.add(one, &self.mirror(two))
    }

    /// `point` added to itself `times` times: double for every binary
    /// digit, and add the point where the digit is 1.
    pub fn times(&self, times: &Big, point: &Point) -> Point {
        let mut sum = Point::Zero;
        for i in (0..times.bits()).rev() {
            sum = self.add(&sum, &sum);
            if times.bit(i) {
                sum = self.add(&sum, point);
            }
        }
        sum
    }

    /// The point with this x and an even y. About half of all x have none.
    pub fn at_x(&self, x: &Big) -> Option<Point> {
        if *x >= self.p {
            return None;
        }
        let y = self.root(&self.right_side(x))?;
        let y = if y.is_even() { y } else { self.p.sub(&y) };
        Some(Point::At { x: x.clone(), y })
    }

    /// A number that gives `square` when multiplied by itself.
    fn root(&self, square: &Big) -> Option<Big> {
        if self.p.bits() <= 16 {
            // a small clock: try every hour
            return (0..self.p.limbs()[0])
                .map(Big::from_u64)
                .find(|y| y.mul_on(y, &self.p) == *square);
        }
        // Works on a clock that leaves 3 when divided by 4, as this one
        // does. The check at the end finds the numbers without a root.
        let quarter = self.p.add(&Big::one()).divrem(&Big::from_u64(4)).0;
        let y = square.pow_on(&quarter, &self.p);
        (y.mul_on(&y, &self.p) == *square).then_some(y)
    }
}

/// How points of secp256k1 travel. The zero point is never sent.
impl Point {
    /// 33 bytes: 2 for an even y or 3 for an odd one, then x.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let Point::At { x, y } = self else {
            return Err(Error::BadPoint);
        };
        let mut bytes = vec![if y.is_even() { 2 } else { 3 }];
        bytes.extend(x.to_bytes(32)?);
        Ok(bytes)
    }

    /// 65 bytes: 4, then x, then y.
    pub fn to_long_bytes(&self) -> Result<Vec<u8>, Error> {
        let Point::At { x, y } = self else {
            return Err(Error::BadPoint);
        };
        let mut bytes = vec![4];
        bytes.extend(x.to_bytes(32)?);
        bytes.extend(y.to_bytes(32)?);
        Ok(bytes)
    }

    /// Reads 33 bytes. What comes out is always on the curve, because y is
    /// worked out from x.
    pub fn from_bytes(curve: &Curve, bytes: &[u8]) -> Result<Point, Error> {
        let (even, x) = match bytes {
            [2, x @ ..] => (true, x),
            [3, x @ ..] => (false, x),
            _ => return Err(Error::BadPoint),
        };
        if bytes.len() != POINT_BYTES {
            return Err(Error::WrongLength);
        }
        let point = curve.at_x(&Big::from_bytes(x)).ok_or(Error::BadPoint)?;
        Ok(if even { point } else { curve.mirror(&point) })
    }
}

impl fmt::Display for Point {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Point::Zero => write!(f, "zero"),
            Point::At { x, y } => write!(f, "({x}, {y})"),
        }
    }
}
