// Copyright (c) 2022, Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

use std::ops::AddAssign;

/// Lazy evaluation of the product of the Pascal matrix with a column, returning one entry at a
/// time. The Pascal matrix has the binomial coefficient `(i + k choose i)` in row `i` and column
/// `k`, so entry `i` of the product with the column `x` is `∑ₖ (i + k choose i) · x[k]`. Computing
/// the next entry takes `x.len() - 1` additions.
/// The construction is from <https://eprint.iacr.org/2023/1175.pdf>.
///
/// `+=` on `C` must be the addition of a commutative monoid, as it is for scalars and group
/// elements: the multiplier adds the terms in its own order.
pub struct LazyPascalVectorMultiplier<C> {
    height: usize,
    buffer: Vec<C>,
    counter: usize,
}

impl<C: Copy + AddAssign> LazyPascalVectorMultiplier<C> {
    /// Create a new lazy Pascal vector iterator that will yield `height` elements: the first
    /// `height` entries of the product of the Pascal matrix with `vector`, and then `None`.
    /// Panics if the input vector is shorter than `height` or if `height` is zero.
    pub fn new(height: usize, vector: Vec<C>) -> Self {
        assert!(height <= vector.len() && height > 0);
        Self {
            height,
            buffer: vector,
            counter: 0,
        }
    }

    /// The remaining number of elements this iterator will yield.
    fn remaining(&self) -> usize {
        self.height - self.counter
    }
}

impl<C: Copy + AddAssign> Iterator for LazyPascalVectorMultiplier<C> {
    type Item = C;

    fn next(&mut self) -> Option<Self::Item> {
        if self.counter >= self.height {
            return None;
        }
        for j in (1..self.buffer.len()).rev() {
            let term = self.buffer[j];
            self.buffer[j - 1] += term;
        }
        self.counter += 1;
        Some(self.buffer[0])
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.remaining();
        (remaining, Some(remaining))
    }
}

impl<C: Copy + AddAssign> ExactSizeIterator for LazyPascalVectorMultiplier<C> {}

/// Lazy evaluation of the products of the Pascal matrix with each column of a matrix, returning one
/// entry at a time. See [LazyPascalVectorMultiplier] for the Pascal matrix and the requirement on
/// `+=`. Computing the next entry takes `w - 1` additions, where `w` is the length of the columns.
/// The construction is from <https://eprint.iacr.org/2023/1175.pdf>.
///
/// Over a prime field whose characteristic is at least `w`, any `height` columns of the first
/// `height` rows of the Pascal matrix are linearly independent: the matrix is super-invertible. So
/// if at least `height` entries of a column are uniformly random, independent of each other and of
/// the other entries, the `height` outputs for that column are uniformly random.
pub struct LazyPascalMatrixMultiplier<C> {
    height: usize,
    buffers: Vec<Vec<C>>,
    current_vector: LazyPascalVectorMultiplier<C>,
}

impl<C: Copy + AddAssign> LazyPascalMatrixMultiplier<C> {
    /// Create a new lazy Pascal matrix iterator that will yield `height * columns.len()` elements:
    /// the first `height` entries of the product of the Pascal matrix with each column, starting
    /// with the last column, and then `None`.
    /// Panics if
    /// * `columns` is empty,
    /// * if the columns are not all of the same length that is at least `height`,
    /// * if `height` is zero.
    ///
    /// `len()` requires `height * columns.len()` to fit in a `usize`, which holds unless `C` is
    /// zero-sized.
    pub fn new(height: usize, columns: Vec<Vec<C>>) -> Self {
        let mut buffers = columns;
        let last = buffers.pop().unwrap();
        for column in buffers.iter() {
            assert!(column.len() == last.len());
        }
        Self {
            height,
            current_vector: LazyPascalVectorMultiplier::new(height, last),
            buffers,
        }
    }

    fn remaining(&self) -> usize {
        self.current_vector.remaining() + self.buffers.len() * self.height
    }
}

impl<C: Copy + AddAssign> Iterator for LazyPascalMatrixMultiplier<C> {
    type Item = C;

    fn next(&mut self) -> Option<Self::Item> {
        if self.current_vector.remaining() == 0 {
            if let Some(column) = self.buffers.pop() {
                self.current_vector = LazyPascalVectorMultiplier::new(self.height, column);
            }
        }
        self.current_vector.next()
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.remaining();
        (remaining, Some(remaining))
    }
}

impl<C: Copy + AddAssign> ExactSizeIterator for LazyPascalMatrixMultiplier<C> {}

#[test]
fn test_small_lazy_pascal_vector() {
    use fastcrypto::groups::bls12381::Scalar;
    use itertools::Itertools;

    let expected = [
        vec![1, 1, 1, 1],
        vec![1, 2, 3, 4],
        vec![1, 3, 6, 10],
        vec![1, 4, 10, 20],
        vec![1, 5, 15, 35],
    ];

    for i in 0..5 {
        let mut x = vec![Scalar::from(0u128); 5];
        x[i] = Scalar::from(1u128);
        let y = LazyPascalVectorMultiplier::new(4, x).collect_vec();
        assert_eq!(
            y,
            expected[i]
                .iter()
                .map(|&v| Scalar::from(v))
                .collect::<Vec<_>>()
        );
    }
}

#[test]
fn test_small_lazy_pascal_matrix() {
    use fastcrypto::groups::bls12381::Scalar;
    use itertools::Itertools;

    let expected = [vec![1, 3, 6, 10], vec![1, 2, 3, 4], vec![1, 1, 1, 1]];

    let columns = (0..3)
        .map(|i| {
            let mut x = vec![Scalar::from(0u128); 7];
            x[i] = Scalar::from(1u128);
            x
        })
        .collect::<Vec<_>>();

    let y = LazyPascalMatrixMultiplier::new(4, columns);

    assert_eq!(y.len(), 12);

    let expected_flat: Vec<Scalar> = expected
        .iter()
        .flatten()
        .map(|&v| Scalar::from(v))
        .collect();
    assert_eq!(y.collect_vec(), expected_flat);
}

#[test]
fn test_large_lazy_pascal_matrix() {
    use fastcrypto::groups::bls12381::Scalar;
    use itertools::Itertools;

    let expected = [
        vec![1, 7, 28, 84, 210, 462, 924],
        vec![1, 6, 21, 56, 126, 252, 462],
        vec![1, 5, 15, 35, 70, 126, 210],
        vec![1, 4, 10, 20, 35, 56, 84],
        vec![1, 3, 6, 10, 15, 21, 28],
        vec![1, 2, 3, 4, 5, 6, 7],
        vec![1, 1, 1, 1, 1, 1, 1],
    ];

    let columns = (0..7)
        .map(|i| {
            let mut x = vec![Scalar::from(0u128); 7];
            x[i] = Scalar::from(1u128);
            x
        })
        .collect::<Vec<_>>();

    let y = LazyPascalMatrixMultiplier::new(7, columns);

    assert_eq!(y.len(), 49);

    let expected_flat: Vec<Scalar> = expected
        .iter()
        .flatten()
        .map(|&v| Scalar::from(v))
        .collect();
    assert_eq!(y.collect_vec(), expected_flat);
}

#[test]
fn random_test_vector() {
    use fastcrypto::groups::bls12381::Scalar;
    use fastcrypto::groups::Scalar as _;
    use itertools::Itertools;

    // Full 7x7 Pascal matrix for comparison.
    let p7 = [
        vec![1, 1, 1, 1, 1, 1, 1],
        vec![1, 2, 3, 4, 5, 6, 7],
        vec![1, 3, 6, 10, 15, 21, 28],
        vec![1, 4, 10, 20, 35, 56, 84],
        vec![1, 5, 15, 35, 70, 126, 210],
        vec![1, 6, 21, 56, 126, 252, 462],
        vec![1, 7, 28, 84, 210, 462, 924],
    ];

    let mut rng = rand::thread_rng();
    let v = (0..7).map(|_| Scalar::rand(&mut rng)).collect_vec();

    // Compute expected result using naive matrix-vector multiplication.
    let expected = p7
        .iter()
        .map(|row| {
            row.iter()
                .zip(&v)
                .map(|(&a, b)| Scalar::from(a) * b)
                .reduce(|a, b| a + b)
                .unwrap()
        })
        .collect_vec();

    let actual = LazyPascalVectorMultiplier::new(7, v).collect_vec();

    assert_eq!(actual, expected);
}
