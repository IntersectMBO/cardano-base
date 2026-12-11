{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE CPP #-}
{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DerivingVia #-}
{-# LANGUAGE FlexibleContexts #-}
{-# LANGUAGE ForeignFunctionInterface #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE RoleAnnotations #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE TypeApplications #-}
{-# LANGUAGE TypeFamilyDependencies #-}

module Cardano.Crypto.EllipticCurve.BLS12_381.Internal (
  -- * Unsafe Types
  ScalarPtr (..),
  PointPtr (..),
  AffinePtr (..),
  PointArrayPtr (..),
  AffineArrayPtr (..),
  AffineBlockPtr (..),
  Point1Ptr,
  Point2Ptr,
  Affine1Ptr,
  Affine2Ptr,
  PTPtr,

  -- * Phantom Types
  Curve1,
  Curve2,
  DualCurve,

  -- * Error codes
  c_blst_success,
  c_blst_error_bad_encoding,
  c_blst_error_point_not_on_curve,
  c_blst_error_point_not_in_group,
  c_blst_error_aggr_type_mismatch,
  c_blst_error_verify_fail,
  c_blst_error_pk_is_infinity,
  c_blst_error_bad_scalar,

  -- * Safe types
  Affine,
  Affine1,
  Affine2,
  AffineSize,
  BLSTError (..),
  Point (..),
  UncheckedPoint (..),
  Point1,
  Point2,
  PointSize,
  CompressedPointSize,
  SerializedPointSize,
  PT,
  Scalar (..),
  Fr (..),
  unsafePointFromPointPtr,

  -- * The period of scalars
  scalarPeriod,

  -- * Curve abstraction
  BLS (
    c_blst_on_curve,
    c_blst_add_or_double,
    c_blst_mult,
    c_blst_cneg,
    c_blst_scratch_sizeof,
    c_blst_to_affines,
    c_blst_mult_pippenger,
    c_blst_hash,
    c_blst_compress,
    c_blst_serialize,
    c_blst_uncompress,
    c_blst_deserialize,
    c_blst_in_g,
    c_blst_to_affine,
    c_blst_from_affine,
    c_blst_affine_in_g,
    c_blst_generator,
    c_blst_p_is_equal,
    c_blst_p_is_inf,
    c_blst_sk_to_pk,
    c_blst_sign,
    c_blst_core_verify
  ),

  -- * Pairing check
  c_blst_miller_loop,

  -- * FP12 functions

  --
  c_blst_fp12_mul,
  c_blst_fp12_is_equal,
  c_blst_fp12_finalverify,

  -- * Scalar functions
  c_blst_scalar_fr_check,
  c_blst_scalar_from_fr,
  c_blst_fr_from_scalar,
  c_blst_scalar_from_be_bytes,
  c_blst_bendian_from_scalar,
  c_blst_keygen,

  -- * Marshalling functions
  sizePoint,
  withPoint,
  withNewPoint,
  withNewPoint_,
  withNewPoint',
  clonePoint,
  compressedSizePoint,
  serializedSizePoint,
  sizeAffine,
  withAffine,
  withNewAffine,
  withNewAffine_,
  withNewAffine',
  withPointArray,
  sizePT,
  withPT,
  withNewPT,
  withNewPT_,
  withNewPT',
  sizeScalar,
  withScalar,
  withNewScalar,
  withNewScalar_,
  withNewScalar',
  withScalarArray,
  cloneScalar,
  sizeFr,
  withFr,
  withNewFr,
  withNewFr_,
  withNewFr',
  cloneFr,

  -- * Utility
  withMaybeCStringLen,
  integerAsCStrL,
  cstrToInteger,
  integerToBS,
  padBS,
  mkBLSTError,

  -- * Point1/G1 operations
  blsInGroup,
  blsAddOrDouble,
  blsMult,
  blsCneg,
  blsNeg,
  blsMSM,
  blsCompress,
  blsSerialize,
  blsUncompress,
  blsDeserialize,
  blsUncompressUnchecked,
  blsDeserializeUnchecked,
  checkInGroup,
  unsafeAssumeInGroup,
  blsAddOrDoubleUnchecked,
  blsIsInfUnchecked,
  toAffineUnchecked,
  blsCompressUnchecked,
  blsSerializeUnchecked,
  blsHash,
  blsGenerator,
  blsIsInf,
  blsZero,
  toAffine,
  fromAffine,
  affineInG,

  -- * PT operations
  ptMult,
  ptFinalVerify,

  -- * Scalar / Fr operations
  scalarFromFr,
  frFromScalar,
  frFromCanonicalScalar,
  scalarFromBS,
  scalarToBS,
  scalarFromInteger,
  scalarToInteger,
  scalarCanonical,

  -- * Pairings
  millerLoop,
  finalVerifyPairs,
)
where

#include "blst_util.h"

import Cardano.Crypto.PinnedSizedBytes (PinnedSizedBytes, psbCreate, psbCreateResult, psbUseAsCPtr)
import Control.DeepSeq (NFData (..))
import Data.Bits (shiftL, shiftR, (.&.), (.|.))
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Internal as BSI
import qualified Data.ByteString.Unsafe as BSU
import Data.Foldable (foldrM)
import Data.Kind (Type)
import Data.Proxy (Proxy (..))
import Data.Void
import Foreign (Storable (..), Word8, poke, sizeOf)
import Foreign.C.String
import Foreign.C.Types
import Foreign.ForeignPtr
import Foreign.Marshal.Alloc (allocaBytes)
import Foreign.Marshal.Utils (copyBytes, fromBool, toBool)
import Foreign.Ptr (Ptr, castPtr, nullPtr, plusPtr)
import GHC.TypeLits (KnownNat, Nat, natVal)
import NoThunks.Class (NoThunks (..))
import System.IO.Unsafe (unsafePerformIO)

---- Phantom Types

data Curve1
data Curve2

-- | A type family mapping a curve to its dual curve (its an involution).
type family DualCurve curve = dual | dual -> curve where
  DualCurve Curve1 = Curve2
  DualCurve Curve2 = Curve1

---- Unsafe PointPtr types

-- | A pointer to a (projective) point one of the two elliptical curves
newtype PointPtr curve = PointPtr (Ptr Word8)

-- | A pointer to an array of pointers to points
newtype PointArrayPtr curve = PointArrayPtr (Ptr Void)

type Point1Ptr = PointPtr Curve1
type Point2Ptr = PointPtr Curve2

type Point1ArrayPtr = PointArrayPtr Curve1
type Point2ArrayPtr = PointArrayPtr Curve2

-- | A pointer to an affine point on one of the two elliptical curves
newtype AffinePtr curve = AffinePtr (Ptr Word8)

-- | A pointer to a contiguous array of affine points
newtype AffineBlockPtr curve = AffineBlockPtr (Ptr Void)

-- | A pointer to an array of pointers to affine points
newtype AffineArrayPtr curve = AffineArrayPtr (Ptr Void)

type Affine1Ptr = AffinePtr Curve1
type Affine2Ptr = AffinePtr Curve2

type Affine1BlockPtr = AffineBlockPtr Curve1
type Affine2BlockPtr = AffineBlockPtr Curve2

type Affine1ArrayPtr = AffineArrayPtr Curve1
type Affine2ArrayPtr = AffineArrayPtr Curve2

newtype PTPtr = PTPtr (Ptr Word8)

unsafePointFromPointPtr :: forall curve. BLS curve => PointPtr curve -> Point curve
unsafePointFromPointPtr (PointPtr srcPtr) =
  unsafePerformIO $ do
    psb <- psbCreate @(PointSize curve) $ \dstPtr ->
      copyBytes dstPtr srcPtr (sizePoint (Proxy @curve))
    return (Point psb)

eqAffinePtr :: forall curve. BLS curve => AffinePtr curve -> AffinePtr curve -> IO Bool
eqAffinePtr (AffinePtr a) (AffinePtr b) =
  (== 0) <$> c_memcmp (castPtr a) (castPtr b) (sizeAffine_ (Proxy @curve))

instance BLS curve => Eq (AffinePtr curve) where
  a == b = unsafePerformIO $ eqAffinePtr a b

---- Safe Point types / marshalling

-- | Type family to get the size of a point on a given curve
type family PointSize curve where
  PointSize Curve1 = CARDANO_BLST_P1_SIZE
  PointSize Curve2 = CARDANO_BLST_P2_SIZE

-- NOTE: These sizes come from the Zcash-compatible serialization format
-- used by blst for G1/G2 (blst_{p1,p2}_*). See `blst.h`:
--
--   void blst_p1_serialize(byte out[96], const blst_p1 *in);
--   void blst_p1_compress(byte out[48], const blst_p1 *in);
--   void blst_p2_serialize(byte out[192], const blst_p2 *in);
--   void blst_p2_compress(byte out[96], const blst_p2 *in);
--
-- i.e. G1/G2 elements are 96/192 bytes uncompressed, 48/96 bytes compressed.

-- | Type family to get the size of a compressed point on a given curve
type family CompressedPointSize (curve :: Type) :: Nat where
  CompressedPointSize Curve1 = 48
  CompressedPointSize Curve2 = 96

-- | Type family to get the size of a serialized point on a given curve
type family SerializedPointSize (curve :: Type) :: Nat where
  SerializedPointSize Curve1 = 96
  SerializedPointSize Curve2 = 192

-- | A point on an elliptic curve. This type guarantees that the point is part of the
-- | prime order subgroup.
newtype Point curve = Point (PinnedSizedBytes (PointSize curve))
  deriving newtype (NFData, NoThunks, Show)

-- Making sure different 'Point's are not 'Coercible', which would ruin the
-- intended type safety:
type role Point nominal

-- | A point on an elliptic curve that is /not/ known to be part of the prime
-- order subgroup, as produced by 'blsUncompressUnchecked' and
-- 'blsDeserializeUnchecked'. Turn it into a 'Point' with 'checkInGroup', or,
-- when the point is known to be in the subgroup already, with
-- 'unsafeAssumeInGroup'.
newtype UncheckedPoint curve = UncheckedPoint (Point curve)
  deriving newtype (NFData, NoThunks, Show, Eq)

type role UncheckedPoint nominal

type Point1 = Point Curve1
type Point2 = Point Curve2

-- | Type family to get the size of an affine point on a given curve
type family AffineSize curve where
  AffineSize Curve1 = CARDANO_BLST_AFFINE1_SIZE
  AffineSize Curve2 = CARDANO_BLST_AFFINE2_SIZE

newtype Affine curve = Affine (PinnedSizedBytes (AffineSize curve))

-- Making sure different 'Affine's are not 'Coercible', which would ruin the
-- intended type safety:
type role Affine nominal

type Affine1 = Affine Curve1
type Affine2 = Affine Curve2

-- | Target element without the final exponantiation. By defining target elements
-- | as such, we save up the final exponantiation when computing a pairing, and only
-- | compute it when necessary (e.g. comparison with another point or serialisation)
newtype PT = PT (PinnedSizedBytes CARDANO_BLST_FP12_SIZE)

-- | Sizes of various representations of elliptic curve points.
-- | Size of a curve point in memory
sizePoint :: forall curve. BLS curve => Proxy curve -> Int
sizePoint = fromIntegral @CSize @Int . sizePoint_

-- | Size of a curved point when serialized in compressed form
compressedSizePoint :: forall curve. BLS curve => Proxy curve -> Int
compressedSizePoint = fromIntegral @CSize @Int . compressedSizePoint_

-- | Size of a curved point when serialized in uncompressed form
serializedSizePoint :: forall curve. BLS curve => Proxy curve -> Int
serializedSizePoint = fromIntegral @CSize @Int . serializedSizePoint_

-- | In-memory size of the affine representation of a curve point
sizeAffine :: forall curve. BLS curve => Proxy curve -> Int
sizeAffine = fromIntegral @CSize @Int . sizeAffine_

withPoint :: forall a curve. Point curve -> (PointPtr curve -> IO a) -> IO a
withPoint (Point psb) go =
  psbUseAsCPtr psb $ \ptr ->
    go (PointPtr ptr)

withNewPoint :: forall curve a. BLS curve => (PointPtr curve -> IO a) -> IO (a, Point curve)
withNewPoint go = do
  (psb, a) <- psbCreateResult @(PointSize curve) (go . PointPtr)
  return (a, Point psb)

withNewPoint_ :: BLS curve => (PointPtr curve -> IO a) -> IO a
withNewPoint_ = fmap fst . withNewPoint

withNewPoint' :: BLS curve => (PointPtr curve -> IO a) -> IO (Point curve)
withNewPoint' = fmap snd . withNewPoint

clonePoint :: forall curve. BLS curve => Point curve -> IO (Point curve)
clonePoint (Point src) = do
  dst <- psbCreate @(PointSize curve) $ \dstPtr ->
    psbUseAsCPtr src $ \srcPtr ->
      copyBytes dstPtr srcPtr (sizePoint (Proxy @curve))
  return (Point dst)

withAffine :: forall a curve. Affine curve -> (AffinePtr curve -> IO a) -> IO a
withAffine (Affine psb) go = do
  psbUseAsCPtr psb $ \ptr ->
    go (AffinePtr ptr)

withNewAffine :: forall curve a. BLS curve => (AffinePtr curve -> IO a) -> IO (a, Affine curve)
withNewAffine go = do
  (psb, a) <- psbCreateResult @(AffineSize curve) (go . AffinePtr)
  return (a, Affine psb)

withNewAffine_ :: BLS curve => (AffinePtr curve -> IO a) -> IO a
withNewAffine_ = fmap fst . withNewAffine

withNewAffine' :: BLS curve => (AffinePtr curve -> IO a) -> IO (Affine curve)
withNewAffine' = fmap snd . withNewAffine

withPointArray :: [Point curve] -> (Int -> PointArrayPtr curve -> IO a) -> IO a
withPointArray points go = do
  let numPoints = length points
      sizeReference = sizeOf (nullPtr :: Ptr ())
  allocaBytes (numPoints * sizeReference) $ \ptr ->
    -- The accumulate function ensures that each `withPoint` call is properly nested.
    -- This guarantees that the foreign pointers remain valid while we populate `ptr`.
    -- If we instead used `zipWithM_` for example, the pointers could be finalized too early.
    -- By nesting `withPoint` calls in `accumulate`, we ensure they stay in scope until `go` is executed.
    let accumulate _ [] =
          go numPoints (PointArrayPtr (castPtr ptr))
        accumulate curPtr (point : rest) =
          withPoint point $ \(PointPtr pPtr) -> do
            poke curPtr pPtr
            accumulate (curPtr `plusPtr` sizeReference) rest
     in accumulate ptr points

withPT :: PT -> (PTPtr -> IO a) -> IO a
withPT (PT psb) go = psbUseAsCPtr psb $ \ptr ->
  go (PTPtr ptr)

withNewPT :: (PTPtr -> IO a) -> IO (a, PT)
withNewPT go = do
  (psb, a) <- psbCreateResult @CARDANO_BLST_FP12_SIZE (go . PTPtr)
  return (a, PT psb)

withNewPT_ :: (PTPtr -> IO a) -> IO a
withNewPT_ = fmap fst . withNewPT

withNewPT' :: (PTPtr -> IO a) -> IO PT
withNewPT' = fmap snd . withNewPT

sizePT :: Int
sizePT = CARDANO_BLST_FP12_SIZE

---- Curve operations

-- | BLS curve operations. Class methods are low-level; user code will want to
-- use higher-level wrappers such as 'blsAddOrDouble', 'blsMult', 'blsCneg', 'blsNeg', etc.
class
  ( KnownNat (PointSize curve)
  , KnownNat (AffineSize curve)
  , KnownNat (CompressedPointSize curve)
  , KnownNat (SerializedPointSize curve)
  ) =>
  BLS curve
  where
  c_blst_on_curve :: PointPtr curve -> IO Bool

  c_blst_add_or_double :: PointPtr curve -> PointPtr curve -> PointPtr curve -> IO ()
  c_blst_mult :: PointPtr curve -> PointPtr curve -> ScalarPtr -> CSize -> IO ()
  c_blst_cneg :: PointPtr curve -> Bool -> IO ()

  c_blst_scratch_sizeof :: Proxy curve -> CSize -> CSize
  c_blst_to_affines :: AffineBlockPtr curve -> PointArrayPtr curve -> CSize -> IO ()
  c_blst_mult_pippenger ::
    PointPtr curve -> AffineArrayPtr curve -> CSize -> ScalarArrayPtr -> CSize -> ScratchPtr -> IO ()

  c_blst_hash ::
    PointPtr curve -> Ptr CChar -> CSize -> Ptr CChar -> CSize -> Ptr CChar -> CSize -> IO ()
  c_blst_compress :: Ptr CChar -> PointPtr curve -> IO ()
  c_blst_serialize :: Ptr CChar -> PointPtr curve -> IO ()
  c_blst_uncompress :: AffinePtr curve -> Ptr CChar -> IO CInt
  c_blst_deserialize :: AffinePtr curve -> Ptr CChar -> IO CInt

  c_blst_in_g :: PointPtr curve -> IO Bool
  c_blst_to_affine :: AffinePtr curve -> PointPtr curve -> IO ()
  c_blst_from_affine :: PointPtr curve -> AffinePtr curve -> IO ()
  c_blst_affine_in_g :: AffinePtr curve -> IO Bool
  c_blst_generator :: PointPtr curve

  c_blst_p_is_equal :: PointPtr curve -> PointPtr curve -> IO Bool
  c_blst_p_is_inf :: PointPtr curve -> IO Bool

  c_blst_sk_to_pk :: PointPtr curve -> ScalarPtr -> IO ()
  c_blst_sign ::
    PointPtr (DualCurve curve) -> PointPtr (DualCurve curve) -> ScalarPtr -> IO ()

  -- | Core signature verification function.
  -- This function is used with the following signature:
  --
  -- c_blst_core_verify @curve pk sig True msg msgLen dst dstLen aug augLen
  --
  -- where the `True` indicates we are using the `Hash to Curve` method.
  c_blst_core_verify ::
    AffinePtr curve ->
    AffinePtr (DualCurve curve) ->
    Bool ->
    Ptr CChar ->
    CSize ->
    Ptr CChar ->
    CSize ->
    Ptr CChar ->
    CSize ->
    IO CInt

  millerSide :: PairingSide curve -> PT

  -- | Runtime point size. Delegates to the type-level 'PointSize' so that
  --   compile-time and runtime sizes share a single source of truth.
  sizePoint_ :: Proxy curve -> CSize
  sizePoint_ _ = fromInteger (natVal (Proxy @(PointSize curve)))

  serializedSizePoint_ :: Proxy curve -> CSize
  serializedSizePoint_ _ =
    fromInteger (natVal (Proxy @(SerializedPointSize curve)))
  compressedSizePoint_ :: Proxy curve -> CSize
  compressedSizePoint_ _ =
    fromInteger (natVal (Proxy @(CompressedPointSize curve)))

  -- | Runtime affine point size. Delegates to the type-level 'AffineSize' so that
  --   compile-time and runtime sizes share a single source of truth.
  sizeAffine_ :: Proxy curve -> CSize
  sizeAffine_ _ = fromInteger (natVal (Proxy @(AffineSize curve)))

instance BLS Curve1 where
  c_blst_on_curve p = toBool <$> c_blst_p1_on_curve p

  c_blst_add_or_double = c_blst_p1_add_or_double
  c_blst_mult = c_blst_p1_mult
  c_blst_cneg p bool = c_blst_p1_cneg p (fromBool bool)

  c_blst_scratch_sizeof _ = c_blst_p1s_mult_pippenger_scratch_sizeof
  c_blst_to_affines = c_blst_p1s_to_affine
  c_blst_mult_pippenger = c_blst_p1s_mult_pippenger

  c_blst_hash = c_blst_hash_to_g1
  c_blst_compress = c_blst_p1_compress
  c_blst_serialize = c_blst_p1_serialize
  c_blst_uncompress = c_blst_p1_uncompress
  c_blst_deserialize = c_blst_p1_deserialize

  c_blst_in_g p = toBool <$> c_blst_p1_in_g1 p
  c_blst_to_affine = c_blst_p1_to_affine
  c_blst_from_affine = c_blst_p1_from_affine
  c_blst_affine_in_g p = toBool <$> c_blst_p1_affine_in_g1 p

  c_blst_generator = c_blst_p1_generator

  c_blst_p_is_equal p q = toBool <$> c_blst_p1_is_equal p q
  c_blst_p_is_inf p = toBool <$> c_blst_p1_is_inf p
  c_blst_core_verify p1 p2 bool = c_blst_core_verify_pk_in_g1 p1 p2 (fromBool bool)
  c_blst_sk_to_pk = c_blst_sk_to_pk_in_g1
  c_blst_sign = c_blst_sign_pk_in_g1
  millerSide (g1, g2) = millerLoop g1 g2

instance BLS Curve2 where
  c_blst_on_curve p = toBool <$> c_blst_p2_on_curve p

  c_blst_add_or_double = c_blst_p2_add_or_double
  c_blst_mult = c_blst_p2_mult
  c_blst_cneg p bool = c_blst_p2_cneg p (fromBool bool)

  c_blst_scratch_sizeof _ = c_blst_p2s_mult_pippenger_scratch_sizeof
  c_blst_to_affines = c_blst_p2s_to_affine
  c_blst_mult_pippenger = c_blst_p2s_mult_pippenger

  c_blst_hash = c_blst_hash_to_g2
  c_blst_compress = c_blst_p2_compress
  c_blst_serialize = c_blst_p2_serialize
  c_blst_uncompress = c_blst_p2_uncompress
  c_blst_deserialize = c_blst_p2_deserialize

  c_blst_in_g p = toBool <$> c_blst_p2_in_g2 p
  c_blst_to_affine = c_blst_p2_to_affine
  c_blst_from_affine = c_blst_p2_from_affine
  c_blst_affine_in_g p = toBool <$> c_blst_p2_affine_in_g2 p

  c_blst_generator = c_blst_p2_generator

  c_blst_p_is_equal p q = toBool <$> c_blst_p2_is_equal p q
  c_blst_p_is_inf p = toBool <$> c_blst_p2_is_inf p

  c_blst_sk_to_pk = c_blst_sk_to_pk_in_g2
  c_blst_sign = c_blst_sign_pk_in_g2
  c_blst_core_verify p2 p1 bool = c_blst_core_verify_pk_in_g2 p2 p1 (fromBool bool)
  millerSide (g2, g1) = millerLoop g1 g2

instance BLS curve => Eq (Affine curve) where
  a == b = unsafePerformIO $
    withAffine a $ \aptr ->
      withAffine b $ \bptr ->
        eqAffinePtr aptr bptr

---- Safe Scalar types / marshalling

sizeScalar :: Int
sizeScalar = CARDANO_BLST_SCALAR_SIZE

newtype Scalar = Scalar (PinnedSizedBytes CARDANO_BLST_SCALAR_SIZE)
  deriving newtype (NFData, NoThunks, Show)

withIntScalar :: Integer -> (ScalarPtr -> IO a) -> IO a
withIntScalar i go = do
  s <- scalarFromInteger i
  withScalar s go

withScalar :: Scalar -> (ScalarPtr -> IO a) -> IO a
withScalar (Scalar p2) go = do
  psbUseAsCPtr p2 $ \ptr ->
    go (ScalarPtr ptr)

withNewScalar :: (ScalarPtr -> IO a) -> IO (a, Scalar)
withNewScalar go = do
  (psb, a) <- psbCreateResult @CARDANO_BLST_SCALAR_SIZE (go . ScalarPtr)
  return (a, Scalar psb)

withNewScalar_ :: (ScalarPtr -> IO a) -> IO a
withNewScalar_ = fmap fst . withNewScalar

withNewScalar' :: (ScalarPtr -> IO a) -> IO Scalar
withNewScalar' = fmap snd . withNewScalar

withScalarArray :: [Scalar] -> (Int -> ScalarArrayPtr -> IO a) -> IO a
withScalarArray scalars go = do
  let numScalars = length scalars
      sizeReference = sizeOf (undefined :: Ptr ())
  allocaBytes (numScalars * sizeReference) $ \ptr ->
    -- The accumulate function ensures that each `withScalar` call is properly nested.
    -- This guarantees that the foreign pointers remain valid while we populate `ptr`.
    -- If we instead used `zipWithM_` for example, the pointers could be finalized too early.
    -- By nesting `withScalar` calls in `accumulate`, we ensure they stay in scope until `go` is executed.
    let accumulate _ [] =
          go numScalars (ScalarArrayPtr (castPtr ptr))
        accumulate curPtr (scalar : rest) =
          withScalar scalar $ \(ScalarPtr pPtr) -> do
            poke curPtr pPtr
            accumulate (curPtr `plusPtr` sizeReference) rest
     in accumulate ptr scalars

cloneScalar :: Scalar -> IO Scalar
cloneScalar (Scalar src) = do
  dst <- psbCreate @CARDANO_BLST_SCALAR_SIZE $ \dstPtr ->
    psbUseAsCPtr src $ \srcPtr ->
      copyBytes dstPtr srcPtr sizeScalar
  pure (Scalar dst)

sizeFr :: Int
sizeFr = CARDANO_BLST_FR_SIZE

newtype Fr = Fr (PinnedSizedBytes CARDANO_BLST_FR_SIZE)

withFr :: Fr -> (FrPtr -> IO a) -> IO a
withFr (Fr psb) go = do
  psbUseAsCPtr psb $ \ptr ->
    go (FrPtr ptr)

withNewFr :: (FrPtr -> IO a) -> IO (a, Fr)
withNewFr go = do
  (psb, a) <- psbCreateResult @CARDANO_BLST_FR_SIZE (go . FrPtr)
  return (a, Fr psb)

withNewFr_ :: (FrPtr -> IO a) -> IO a
withNewFr_ = fmap fst . withNewFr

withNewFr' :: (FrPtr -> IO a) -> IO Fr
withNewFr' = fmap snd . withNewFr

cloneFr :: Fr -> IO Fr
cloneFr (Fr src) = do
  dst <- psbCreate @CARDANO_BLST_FR_SIZE $ \dstPtr ->
    psbUseAsCPtr src $ \srcPtr ->
      copyBytes dstPtr srcPtr sizeFr
  return (Fr dst)

scalarToInteger :: Scalar -> IO Integer
scalarToInteger scalar = withScalar scalar $ \scalarPtr -> do
  allocaBytes sizeScalar $ \rawPtr -> do
    c_blst_bendian_from_scalar rawPtr scalarPtr
    cstrToInteger rawPtr sizeScalar

cstrToInteger :: Ptr CChar -> Int -> IO Integer
cstrToInteger p l = do
  go l (castPtr p)
  where
    go :: Int -> Ptr CUChar -> IO Integer
    go n ptr
      | n <= 0 = pure 0
      | otherwise = do
          val <- peek ptr
          res <- go (pred n) (plusPtr ptr 1)
          return $ res .|. shiftL (toInteger val) (8 * pred n)

integerToBS :: Integer -> ByteString
integerToBS k
  | k < 0 = error "Cannot convert negative Integer to ByteString"
  | otherwise = go 0 [] k
  where
    go !i !acc 0 = BSI.unsafePackLenBytes i acc
    go !i !acc n = go (i + 1) (fromIntegral @Integer @Word8 n : acc) (n `shiftR` 8)

padBS :: Int -> ByteString -> ByteString
padBS i b
  | i > BS.length b =
      BS.replicate (i - BS.length b) 0 <> b
  | otherwise =
      b

integerAsCStrL :: Int -> Integer -> (Ptr CChar -> Int -> IO a) -> IO a
integerAsCStrL i n f = do
  let bs = padBS i $ integerToBS n
  BS.useAsCStringLen bs $ uncurry f

scalarFromInteger :: Integer -> IO Scalar
scalarFromInteger n = do
  withNewScalar' $ \scalarPtr -> do
    integerAsCStrL sizeScalar (n `mod` scalarPeriod) $ \str _length -> do
      c_blst_scalar_from_bendian scalarPtr str

---- Unsafe types

newtype ScalarPtr = ScalarPtr (Ptr Word8)

-- | A pointer to an array of pointers to scalars
newtype ScalarArrayPtr = ScalarArrayPtr (Ptr Void)

newtype FrPtr = FrPtr (Ptr Word8)
newtype ScratchPtr = ScratchPtr (Ptr Void)

---- Raw Scalar / Fr functions

foreign import ccall "blst_scalar_fr_check" c_blst_scalar_fr_check :: ScalarPtr -> IO CBool

foreign import ccall "blst_scalar_from_fr" c_blst_scalar_from_fr :: ScalarPtr -> FrPtr -> IO ()
foreign import ccall "blst_fr_from_scalar" c_blst_fr_from_scalar :: FrPtr -> ScalarPtr -> IO ()
foreign import ccall "blst_scalar_from_be_bytes"
  c_blst_scalar_from_be_bytes :: ScalarPtr -> Ptr CChar -> CSize -> IO CBool
foreign import ccall "blst_scalar_from_bendian"
  c_blst_scalar_from_bendian :: ScalarPtr -> Ptr CChar -> IO ()
foreign import ccall "blst_keygen"
  c_blst_keygen :: ScalarPtr -> Ptr CChar -> CSize -> Ptr CChar -> CSize -> IO ()

---- Raw Point1 functions

foreign import ccall "blst_p1_on_curve" c_blst_p1_on_curve :: Point1Ptr -> IO CBool

foreign import ccall "blst_p1_add_or_double"
  c_blst_p1_add_or_double :: Point1Ptr -> Point1Ptr -> Point1Ptr -> IO ()
foreign import ccall "blst_p1_mult"
  c_blst_p1_mult :: Point1Ptr -> Point1Ptr -> ScalarPtr -> CSize -> IO ()
foreign import ccall "blst_p1_cneg" c_blst_p1_cneg :: Point1Ptr -> CBool -> IO ()

foreign import ccall "blst_hash_to_g1"
  c_blst_hash_to_g1 ::
    Point1Ptr -> Ptr CChar -> CSize -> Ptr CChar -> CSize -> Ptr CChar -> CSize -> IO ()
foreign import ccall "blst_p1_compress" c_blst_p1_compress :: Ptr CChar -> Point1Ptr -> IO ()
foreign import ccall "blst_p1_serialize" c_blst_p1_serialize :: Ptr CChar -> Point1Ptr -> IO ()
foreign import ccall "blst_p1_uncompress" c_blst_p1_uncompress :: Affine1Ptr -> Ptr CChar -> IO CInt
foreign import ccall "blst_p1_deserialize"
  c_blst_p1_deserialize :: Affine1Ptr -> Ptr CChar -> IO CInt

foreign import ccall "blst_p1_in_g1" c_blst_p1_in_g1 :: Point1Ptr -> IO CBool

foreign import ccall "blst_p1_generator" c_blst_p1_generator :: Point1Ptr

foreign import ccall "blst_p1_is_equal" c_blst_p1_is_equal :: Point1Ptr -> Point1Ptr -> IO CBool
foreign import ccall "blst_p1_is_inf" c_blst_p1_is_inf :: Point1Ptr -> IO CBool

foreign import ccall "blst_sk_to_pk_in_g1"
  c_blst_sk_to_pk_in_g1 :: Point1Ptr -> ScalarPtr -> IO ()
foreign import ccall "blst_sign_pk_in_g1"
  c_blst_sign_pk_in_g1 :: Point2Ptr -> Point2Ptr -> ScalarPtr -> IO ()

foreign import ccall "blst_p1s_mult_pippenger_scratch_sizeof"
  c_blst_p1s_mult_pippenger_scratch_sizeof :: CSize -> CSize
foreign import ccall "blst_p1s_to_affine"
  c_blst_p1s_to_affine :: Affine1BlockPtr -> Point1ArrayPtr -> CSize -> IO ()
foreign import ccall "blst_p1s_mult_pippenger"
  c_blst_p1s_mult_pippenger ::
    Point1Ptr -> Affine1ArrayPtr -> CSize -> ScalarArrayPtr -> CSize -> ScratchPtr -> IO ()

---- Raw Point2 functions

foreign import ccall "blst_p2_on_curve" c_blst_p2_on_curve :: Point2Ptr -> IO CBool

foreign import ccall "blst_p2_add_or_double"
  c_blst_p2_add_or_double :: Point2Ptr -> Point2Ptr -> Point2Ptr -> IO ()
foreign import ccall "blst_p2_mult"
  c_blst_p2_mult :: Point2Ptr -> Point2Ptr -> ScalarPtr -> CSize -> IO ()
foreign import ccall "blst_p2_cneg" c_blst_p2_cneg :: Point2Ptr -> CBool -> IO ()

foreign import ccall "blst_hash_to_g2"
  c_blst_hash_to_g2 ::
    Point2Ptr -> Ptr CChar -> CSize -> Ptr CChar -> CSize -> Ptr CChar -> CSize -> IO ()
foreign import ccall "blst_p2_compress" c_blst_p2_compress :: Ptr CChar -> Point2Ptr -> IO ()
foreign import ccall "blst_p2_serialize" c_blst_p2_serialize :: Ptr CChar -> Point2Ptr -> IO ()
foreign import ccall "blst_p2_uncompress" c_blst_p2_uncompress :: Affine2Ptr -> Ptr CChar -> IO CInt
foreign import ccall "blst_p2_deserialize"
  c_blst_p2_deserialize :: Affine2Ptr -> Ptr CChar -> IO CInt

foreign import ccall "blst_p2_in_g2" c_blst_p2_in_g2 :: Point2Ptr -> IO CBool

foreign import ccall "blst_p2_generator" c_blst_p2_generator :: Point2Ptr

foreign import ccall "blst_p2_is_equal" c_blst_p2_is_equal :: Point2Ptr -> Point2Ptr -> IO CBool
foreign import ccall "blst_p2_is_inf" c_blst_p2_is_inf :: Point2Ptr -> IO CBool

foreign import ccall "blst_sk_to_pk_in_g2"
  c_blst_sk_to_pk_in_g2 :: Point2Ptr -> ScalarPtr -> IO ()
foreign import ccall "blst_sign_pk_in_g2"
  c_blst_sign_pk_in_g2 :: Point1Ptr -> Point1Ptr -> ScalarPtr -> IO ()

foreign import ccall "blst_p2s_mult_pippenger_scratch_sizeof"
  c_blst_p2s_mult_pippenger_scratch_sizeof :: CSize -> CSize
foreign import ccall "blst_p2s_to_affine"
  c_blst_p2s_to_affine :: Affine2BlockPtr -> Point2ArrayPtr -> CSize -> IO ()
foreign import ccall "blst_p2s_mult_pippenger"
  c_blst_p2s_mult_pippenger ::
    Point2Ptr -> Affine2ArrayPtr -> CSize -> ScalarArrayPtr -> CSize -> ScratchPtr -> IO ()

---- Affine operations

foreign import ccall "blst_p1_to_affine"
  c_blst_p1_to_affine :: AffinePtr Curve1 -> PointPtr Curve1 -> IO ()
foreign import ccall "blst_p2_to_affine"
  c_blst_p2_to_affine :: AffinePtr Curve2 -> PointPtr Curve2 -> IO ()
foreign import ccall "blst_p1_from_affine"
  c_blst_p1_from_affine :: PointPtr Curve1 -> AffinePtr Curve1 -> IO ()
foreign import ccall "blst_p2_from_affine"
  c_blst_p2_from_affine :: PointPtr Curve2 -> AffinePtr Curve2 -> IO ()

foreign import ccall "blst_p1_affine_in_g1" c_blst_p1_affine_in_g1 :: AffinePtr Curve1 -> IO CBool
foreign import ccall "blst_p2_affine_in_g2" c_blst_p2_affine_in_g2 :: AffinePtr Curve2 -> IO CBool

---- PT operations

foreign import ccall "blst_fp12_mul" c_blst_fp12_mul :: PTPtr -> PTPtr -> PTPtr -> IO ()
foreign import ccall "blst_fp12_is_equal" c_blst_fp12_is_equal :: PTPtr -> PTPtr -> IO CBool
foreign import ccall "blst_fp12_finalverify" c_blst_fp12_finalverify :: PTPtr -> PTPtr -> IO CBool

---- Pairing

foreign import ccall "blst_miller_loop"
  c_blst_miller_loop :: PTPtr -> Affine2Ptr -> Affine1Ptr -> IO ()

---- BLS signature aggregation

foreign import ccall "blst_core_verify_pk_in_g1"
  c_blst_core_verify_pk_in_g1 ::
    Affine1Ptr ->
    Affine2Ptr ->
    CBool ->
    Ptr CChar ->
    CSize ->
    Ptr CChar ->
    CSize ->
    Ptr CChar ->
    CSize ->
    IO CInt

foreign import ccall "blst_core_verify_pk_in_g2"
  c_blst_core_verify_pk_in_g2 ::
    Affine2Ptr ->
    Affine1Ptr ->
    CBool ->
    Ptr CChar ->
    CSize ->
    Ptr CChar ->
    CSize ->
    Ptr CChar ->
    CSize ->
    IO CInt

---- Raw BLST error constants

foreign import ccall "cardano_blst_success" c_blst_success :: CInt
foreign import ccall "cardano_blst_error_bad_encoding" c_blst_error_bad_encoding :: CInt
foreign import ccall "cardano_blst_error_point_not_on_curve" c_blst_error_point_not_on_curve :: CInt
foreign import ccall "cardano_blst_error_point_not_in_group" c_blst_error_point_not_in_group :: CInt
foreign import ccall "cardano_blst_error_aggr_type_mismatch" c_blst_error_aggr_type_mismatch :: CInt
foreign import ccall "cardano_blst_error_verify_fail" c_blst_error_verify_fail :: CInt
foreign import ccall "cardano_blst_error_pk_is_infinity" c_blst_error_pk_is_infinity :: CInt
foreign import ccall "cardano_blst_error_bad_scalar" c_blst_error_bad_scalar :: CInt

---- Utility functions

foreign import ccall "memcmp" c_memcmp :: Ptr a -> Ptr a -> CSize -> IO CInt
foreign import ccall "blst_bendian_from_scalar"
  c_blst_bendian_from_scalar :: Ptr CChar -> ScalarPtr -> IO ()

data BLSTError
  = BLST_SUCCESS
  | BLST_BAD_ENCODING
  | BLST_POINT_NOT_ON_CURVE
  | BLST_POINT_NOT_IN_GROUP
  | BLST_AGGR_TYPE_MISMATCH
  | BLST_VERIFY_FAIL
  | BLST_PK_IS_INFINITY
  | BLST_BAD_SCALAR
  | BLST_UNKNOWN_ERROR
  deriving (Show, Eq, Ord, Enum, Bounded)

mkBLSTError :: CInt -> BLSTError
mkBLSTError e
  | e == c_blst_success =
      BLST_SUCCESS
  | e == c_blst_error_bad_encoding =
      BLST_BAD_ENCODING
  | e == c_blst_error_point_not_on_curve =
      BLST_POINT_NOT_ON_CURVE
  | e == c_blst_error_point_not_in_group =
      BLST_POINT_NOT_IN_GROUP
  | e == c_blst_error_aggr_type_mismatch =
      BLST_AGGR_TYPE_MISMATCH
  | e == c_blst_error_verify_fail =
      BLST_VERIFY_FAIL
  | e == c_blst_error_pk_is_infinity =
      BLST_PK_IS_INFINITY
  | e == c_blst_error_bad_scalar =
      BLST_BAD_SCALAR
  | otherwise =
      BLST_UNKNOWN_ERROR

---- Curve point operations

instance BLS curve => Eq (Point curve) where
  a == b = unsafePerformIO $ do
    withPoint a $ \aptr ->
      withPoint b $ \bptr ->
        c_blst_p_is_equal aptr bptr

instance Eq Scalar where
  a == b = scalarToBS a == scalarToBS b

instance Eq Fr where
  a == b =
    unsafePerformIO $
      (==) <$> scalarFromFr a <*> scalarFromFr b

-- | Check whether a point is in the group corresponding to its elliptic curve
blsInGroup :: BLS curve => Point curve -> Bool
blsInGroup p = unsafePerformIO $ withPoint p c_blst_in_g

-- | Curve point addition.
blsAddOrDouble :: BLS curve => Point curve -> Point curve -> Point curve
blsAddOrDouble in1 in2 = unsafePerformIO $ do
  withNewPoint' $ \outp -> do
    withPoint in1 $ \in1p -> do
      withPoint in2 $ \in2p -> do
        c_blst_add_or_double outp in1p in2p

-- | Scalar multiplication of a curve point. The scalar will be brought into
-- the range of modular arithmetic by means of a modulo operation over the
-- 'scalarPeriod'. Negative number will also be brought to the range
-- [0, 'scalarPeriod' - 1] via modular reduction.
blsMult :: BLS curve => Point curve -> Integer -> Point curve
blsMult in1 inS = unsafePerformIO $ do
  withNewPoint' $ \outp -> do
    withPoint in1 $ \in1p -> do
      withIntScalar inS $ \inSp -> do
        -- Multiply by 8, because blst_mult takes number of *bits*, but
        -- sizeScalar is in *bytes*
        c_blst_mult outp in1p inSp (fromIntegral @Int @CSize sizeScalar * 8)

-- | Conditional curve point negation.
-- @blsCneg x cond = if cond then neg x else x@
blsCneg :: BLS curve => Point curve -> Bool -> Point curve
blsCneg in1 cond = unsafePerformIO $ do
  out1 <- clonePoint in1
  withPoint out1 $ \out1p ->
    c_blst_cneg out1p cond
  return out1

-- | Unconditional curve point negation
blsNeg :: BLS curve => Point curve -> Point curve
blsNeg p = blsCneg p True

-- | Decode a compressed point, checking that it is a valid encoding, that it
-- lies on the curve and that it is in the prime-order subgroup.
blsUncompress :: forall curve. BLS curve => ByteString -> Either BLSTError (Point curve)
blsUncompress bs = blsUncompressUnchecked bs >>= checkInGroup

-- | Decode an uncompressed (serialized) point, checking that it is a valid
-- encoding, that it lies on the curve and that it is in the prime-order
-- subgroup.
blsDeserialize :: forall curve. BLS curve => ByteString -> Either BLSTError (Point curve)
blsDeserialize bs = blsDeserializeUnchecked bs >>= checkInGroup

-- | Like 'blsUncompress', but without the subgroup check, which is the
-- expensive part of decoding. The encoding is still validated and the point is
-- still guaranteed to be on the curve, since decompression computes @y@ from
-- @x@.
blsUncompressUnchecked ::
  forall curve. BLS curve => ByteString -> Either BLSTError (UncheckedPoint curve)
blsUncompressUnchecked bs = unsafePerformIO $ do
  BSU.unsafeUseAsCStringLen bs $ \(bytes, numBytes) ->
    if numBytes == compressedSizePoint (Proxy @curve)
      then do
        (err, affine) <- withNewAffine $ \ap -> c_blst_uncompress ap bytes
        if err /= 0
          then return $ Left $ mkBLSTError err
          else return $ Right $ UncheckedPoint $ fromAffine affine
      else do
        return $ Left BLST_BAD_ENCODING

-- | Like 'blsDeserialize', but without the subgroup check. The encoding is
-- still validated and the point is still checked to lie on the curve.
blsDeserializeUnchecked ::
  forall curve. BLS curve => ByteString -> Either BLSTError (UncheckedPoint curve)
blsDeserializeUnchecked bs = unsafePerformIO $ do
  BSU.unsafeUseAsCStringLen bs $ \(bytes, numBytes) ->
    -- blst's deserialization accepts both compressed and uncompressed points;
    -- when the compression flag (the top bit of the first byte) is set it decompresses
    -- the first 'compressedSizePoint' bytes and ignores the rest. We reject that,
    -- and decode only the uncompressed encoding, as blst's Rust bindings do:
    -- https://github.com/supranational/blst/blob/8c7db7fe8d2ce6e76dc398ebd4d475c0ec564355/bindings/rust/src/lib.rs#L870-L871
    if numBytes == serializedSizePoint (Proxy @curve) && BSU.unsafeHead bs .&. 0x80 == 0
      then do
        (err, affine) <- withNewAffine $ \ap -> c_blst_deserialize ap bytes
        if err /= 0
          then return $ Left $ mkBLSTError err
          else return $ Right $ UncheckedPoint $ fromAffine affine
      else do
        return $ Left BLST_BAD_ENCODING

-- | Check that an 'UncheckedPoint' is in the prime-order subgroup.
checkInGroup :: BLS curve => UncheckedPoint curve -> Either BLSTError (Point curve)
checkInGroup (UncheckedPoint p)
  | blsInGroup p = Right p
  | otherwise = Left BLST_POINT_NOT_IN_GROUP

-- | Treat an 'UncheckedPoint' as a 'Point' __without checking__ that it is in
-- the prime-order subgroup.
--
-- Only use this on points that are already known to be in the subgroup, e.g.
-- decoded from bytes produced by 'blsCompress' or 'blsSerialize', or from
-- bytes that were accepted by 'blsUncompress' or 'blsDeserialize' earlier and
-- have been stored since.
--
-- The risk is cryptographic, not memory safety: blst treats any on-curve
-- point as a plain fixed-size value, so a point outside the subgroup cannot
-- cause out-of-bounds access or a crash. It does silently break the
-- invariant that every 'Point' is in the subgroup, which the rest of this
-- module and blst rely on for correctness:
--
-- * 'blsMult' reduces the scalar modulo 'scalarPeriod' and blst uses the GLV
--   endomorphism for full-size scalars; both are only valid in the subgroup,
--   so the result is wrong (yet still an on-curve point).
-- * Pairings with such a point are not bilinear over the intended group, and
--   accepting attacker-chosen points outside the subgroup enables
--   small-subgroup and rogue-key style attacks on signatures and aggregates.
-- * blst does not detect any of this, and later operations raise no error.
unsafeAssumeInGroup :: UncheckedPoint curve -> Point curve
unsafeAssumeInGroup (UncheckedPoint p) = p

-- | Curve point addition on 'UncheckedPoint's. Addition is the group law of the
-- whole curve, so the result is correct for any points on the curve, but it is
-- not known to be in the subgroup either.
blsAddOrDoubleUnchecked ::
  BLS curve => UncheckedPoint curve -> UncheckedPoint curve -> UncheckedPoint curve
blsAddOrDoubleUnchecked (UncheckedPoint a) (UncheckedPoint b) =
  UncheckedPoint (blsAddOrDouble a b)

-- | Infinity check on an 'UncheckedPoint'.
blsIsInfUnchecked :: BLS curve => UncheckedPoint curve -> Bool
blsIsInfUnchecked (UncheckedPoint p) = blsIsInf p

-- | The affine form of an 'UncheckedPoint'. 'Affine' does not claim subgroup
-- membership ('affineInG' checks it), so no check is needed.
toAffineUnchecked :: BLS curve => UncheckedPoint curve -> Affine curve
toAffineUnchecked (UncheckedPoint p) = toAffine p

-- | Compressed encoding of an 'UncheckedPoint', which 'blsUncompressUnchecked'
-- decodes. Encoding does not depend on subgroup membership.
blsCompressUnchecked :: BLS curve => UncheckedPoint curve -> ByteString
blsCompressUnchecked (UncheckedPoint p) = blsCompress p

-- | Uncompressed encoding of an 'UncheckedPoint', which
-- 'blsDeserializeUnchecked' decodes. Encoding does not depend on subgroup
-- membership.
blsSerializeUnchecked :: BLS curve => UncheckedPoint curve -> ByteString
blsSerializeUnchecked (UncheckedPoint p) = blsSerialize p

blsCompress :: forall curve. BLS curve => Point curve -> ByteString
blsCompress p = BSI.fromForeignPtr (castForeignPtr ptr) 0 (compressedSizePoint (Proxy @curve))
  where
    ptr = unsafePerformIO $ do
      cstr <- mallocForeignPtrBytes (compressedSizePoint (Proxy @curve))
      withForeignPtr cstr $ \cstrp -> do
        withPoint p $ \pp -> do
          c_blst_compress cstrp pp
      return cstr

blsSerialize :: forall curve. BLS curve => Point curve -> ByteString
blsSerialize p = BSI.fromForeignPtr (castForeignPtr ptr) 0 (serializedSizePoint (Proxy @curve))
  where
    ptr = unsafePerformIO $ do
      cstr <- mallocForeignPtrBytes (serializedSizePoint (Proxy @curve))
      withForeignPtr cstr $ \cstrp -> do
        withPoint p $ \pp -> do
          c_blst_serialize cstrp pp
      return cstr

-- | @blsHash msg mDST mAug@ generates the elliptic curve blsHash for the given
-- message @msg@; @mDST@ and @mAug@ are the optional @aug@ and @dst@
-- arguments.
blsHash :: BLS curve => ByteString -> Maybe ByteString -> Maybe ByteString -> Point curve
blsHash msg mDST mAug = unsafePerformIO $
  BSU.unsafeUseAsCStringLen msg $ \(msgPtr, msgLen) ->
    withMaybeCStringLen mDST $ \(dstPtr, dstLen) ->
      withMaybeCStringLen mAug $ \(augPtr, augLen) ->
        withNewPoint' $ \pPtr ->
          c_blst_hash
            pPtr
            msgPtr
            (fromIntegral @Int @CSize msgLen)
            dstPtr
            (fromIntegral @Int @CSize dstLen)
            augPtr
            (fromIntegral @Int @CSize augLen)

toAffine :: BLS curve => Point curve -> Affine curve
toAffine p = unsafePerformIO $
  withPoint p $ \pp ->
    withNewAffine' $ \affinePtr ->
      c_blst_to_affine affinePtr pp

fromAffine :: BLS curve => Affine curve -> Point curve
fromAffine affine = unsafePerformIO $
  withAffine affine $ \affinePtr ->
    withNewPoint' $ \pp ->
      c_blst_from_affine pp affinePtr

-- | Infinity check on curve points.
blsIsInf :: BLS curve => Point curve -> Bool
blsIsInf p = unsafePerformIO $ withPoint p c_blst_p_is_inf

affineInG :: BLS curve => Affine curve -> Bool
affineInG affine =
  unsafePerformIO $
    withAffine affine c_blst_affine_in_g

blsGenerator :: BLS curve => Point curve
blsGenerator = unsafePointFromPointPtr c_blst_generator

blsZero :: forall curve. BLS curve => Point curve
blsZero =
  -- Compressed serialised G1/G2 points are bytestrings of length 48/96: see CIP-0381.
  let b = BS.pack (0xc0 : replicate (compressedSizePoint (Proxy @curve) - 1) 0x00)
   in case blsUncompress b of
        Left err ->
          error $ "Unexpected failure deserialising point at infinity on BLS12_381.G1: " ++ show err
        Right infinity ->
          infinity -- The zero point on this curve is chosen to be the point at infinity.
          ---- Scalar / Fr operations

scalarFromFr :: Fr -> IO Scalar
scalarFromFr fr =
  withNewScalar' $ \scalarPtr ->
    withFr fr $ \frPtr ->
      c_blst_scalar_from_fr scalarPtr frPtr

frFromScalar :: Scalar -> IO Fr
frFromScalar scalar =
  withNewFr' $ \frPtr ->
    withScalar scalar $ \scalarPtr ->
      c_blst_fr_from_scalar frPtr scalarPtr

frFromCanonicalScalar :: Scalar -> IO (Maybe Fr)
frFromCanonicalScalar scalar
  | scalarCanonical scalar =
      Just <$> frFromScalar scalar
  | otherwise =
      return Nothing

scalarFromBS :: ByteString -> Either BLSTError Scalar
scalarFromBS bs = unsafePerformIO $ do
  BSU.unsafeUseAsCStringLen bs $ \(cstr, l) ->
    if l == sizeScalar
      then do
        (success, scalar) <- withNewScalar $ \scalarPtr ->
          c_blst_scalar_from_be_bytes scalarPtr cstr (fromIntegral @Int @CSize l)
        if toBool success
          then return $ Right scalar
          else return $ Left BLST_BAD_SCALAR
      else return $ Left BLST_BAD_SCALAR

scalarToBS :: Scalar -> ByteString
scalarToBS scalar = BSI.fromForeignPtr (castForeignPtr ptr) 0 sizeScalar
  where
    ptr = unsafePerformIO $ do
      cstr <- mallocForeignPtrBytes sizeScalar
      withForeignPtr cstr $ \cstrp -> do
        withScalar scalar $ \scalarPtr -> do
          c_blst_bendian_from_scalar cstrp scalarPtr
      return cstr

scalarCanonical :: Scalar -> Bool
scalarCanonical scalar =
  unsafePerformIO $
    toBool <$> withScalar scalar c_blst_scalar_fr_check

---- MSM operations

-- | Multi-scalar multiplication using the Pippenger algorithm.
-- The scalars will be brought into the range of modular arithmetic
-- by means of a modulo operation over the 'scalarPeriod'.
-- Negative numbers will also be brought to the range
-- [0, 'scalarPeriod' - 1] via modular reduction.
blsMSM :: forall curve. BLS curve => [(Integer, Point curve)] -> Point curve
blsMSM ssAndps = unsafePerformIO $ do
  zeroScalar <- scalarFromInteger 0
  filteredPoints <-
    foldrM
      ( \(s, pt) acc -> do
          -- Here we filter out pairs that will not contribute to the result.
          -- This is also for safety, as the c_blst_to_affines C call
          -- will fail if the input contains the point at infinity.
          -- see https://github.com/supranational/blst/blob/165ec77634495175aefd045a48d3469af6950ea4/src/multi_scalar.c#L11C32-L11C37
          if blsIsInf pt
            then pure acc
            else do
              scalar <- scalarFromInteger s
              -- We also filter out the zero scalar, as for any point pt
              -- we have:
              --
              --    pt ^ 0 = id
              --
              -- Which yields no contribution to summation, and
              -- thus we can skip the point and scalar pair. This filter
              -- saves us an extra input to the more expensive exponential
              -- operation.
              if scalar == zeroScalar
                then return acc
                else return ((scalar, pt) : acc)
      )
      []
      ssAndps
  case filteredPoints of
    [] -> return blsZero
    -- If there is only one point, we revert to blsMult function
    -- The blst_mult_pippenger C call will also not work for
    -- this case on windows builds.
    [(scalar, pt)] -> do
      i <- scalarToInteger scalar
      return (blsMult pt i)
    _ -> do
      let (scalars, points) = unzip filteredPoints

      withNewPoint' @curve $ \resultPtr -> do
        withPointArray points $ \numPoints pointArrayPtr -> do
          withScalarArray scalars $ \_ scalarArrayPtr -> do
            let numPoints' = fromIntegral @Int @CSize numPoints
                scratchSize = fromIntegral @CSize @Int $ c_blst_scratch_sizeof (Proxy @curve) numPoints'
            allocaBytes (numPoints * sizeAffine (Proxy @curve)) $ \affinesBlockPtr -> do
              c_blst_to_affines (AffineBlockPtr affinesBlockPtr) pointArrayPtr numPoints'
              -- Mode 2: contiguous block — [ptr_to_block, null] is sufficient
              -- The affinesBlockPtr is contiguous data, so we use the [block_start, null] calling
              -- convention: the C function reads block_start on the first iteration,
              -- then finds null on all subsequent iterations and walks forward via
              -- point+1 through the contiguous block.
              -- see: https://github.com/IntersectMBO/cardano-base/pull/635#issuecomment-4178160810
              allocaBytes (2 * sizeOf (nullPtr :: Ptr ())) $ \affineVectorPtr -> do
                let ptrArray = castPtr affineVectorPtr :: Ptr (Ptr ())
                pokeElemOff ptrArray 0 (castPtr affinesBlockPtr)
                pokeElemOff ptrArray 1 nullPtr
                let affineArrayPtr = AffineArrayPtr affineVectorPtr
                allocaBytes scratchSize $ \scratchPtr -> do
                  c_blst_mult_pippenger
                    resultPtr
                    affineArrayPtr
                    numPoints'
                    scalarArrayPtr
                    (255 :: CSize)
                    (ScratchPtr scratchPtr)

---- PT operations

ptMult :: PT -> PT -> PT
ptMult a b = unsafePerformIO $
  withPT a $ \ap ->
    withPT b $ \bp ->
      withNewPT' $ \cp ->
        c_blst_fp12_mul cp ap bp

ptEq :: PT -> PT -> Bool
ptEq a b = unsafePerformIO $
  withPT a $ \ap ->
    withPT b $
      fmap toBool . c_blst_fp12_is_equal ap

ptFinalVerify :: PT -> PT -> Bool
ptFinalVerify a b = unsafePerformIO $
  withPT a $ \ap ->
    withPT b $
      fmap toBool . c_blst_fp12_finalverify ap

instance Eq PT where
  (==) = ptEq

---- Pairings

millerLoop :: Point1 -> Point2 -> PT
millerLoop p1 p2 =
  unsafePerformIO $
    withAffine (toAffine p1) $ \ap1 ->
      withAffine (toAffine p2) $ \ap2 ->
        withNewPT' $ \ppt ->
          c_blst_miller_loop ppt ap2 ap1

-- A single side of e(·,·): the point on `curve` and the point on its `DualCurve`.
type PairingSide curve = (Point curve, Point (DualCurve curve))

finalVerifyPairs :: forall curve. BLS curve => PairingSide curve -> PairingSide curve -> Bool
finalVerifyPairs lhs rhs =
  ptFinalVerify (millerSide @curve lhs) (millerSide @curve rhs)

---- Utility

withMaybeCStringLen :: Maybe ByteString -> (CStringLen -> IO a) -> IO a
withMaybeCStringLen Nothing go = go (nullPtr, 0)
withMaybeCStringLen (Just bs) go = BSU.unsafeUseAsCStringLen bs go

-- | The period of scalar modulo operations.
scalarPeriod :: Integer
scalarPeriod = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
