{-# LANGUAGE DataKinds #-}
{-# LANGUAGE DeriveAnyClass #-}
{-# LANGUAGE DeriveGeneric #-}
{-# LANGUAGE DerivingVia #-}
{-# LANGUAGE FlexibleInstances #-}
{-# LANGUAGE GeneralizedNewtypeDeriving #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE PatternSynonyms #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE TypeApplications #-}
{-# LANGUAGE TypeFamilies #-}
-- In `crypton >= 2.0` tha constructor `C.SEC_p112r1` is marked as
-- deprecated which is promoted to an error in the `cabal.project`
-- file. Therefore swith off deprecations in this module for now.
-- See: https://github.com/IntersectMBO/cardano-base/issues/718
{-# OPTIONS_GHC -Wno-deprecations #-}

-- | Mock implementations of verifiable random functions.
module Cardano.Crypto.VRF.Simple (
  SimpleVRF,
  pointFromMaybe,
)
where

import Cardano.Base.Bytes (splitsAt)
import Cardano.Binary (Encoding, FromCBOR (..), ToCBOR (..))
import Cardano.Binary.FixedSizeCodec (
  FixedSizeCodec (..),
  decodeFixedSized,
  encodeFixedSized,
  guardFixedSized,
 )
import Cardano.Crypto.Hash
import Cardano.Crypto.Seed
import Cardano.Crypto.Util
import Cardano.Crypto.VRF.Class
import Control.DeepSeq (NFData, force)
import qualified Crypto.PubKey.ECC.Prim as C
import qualified Crypto.PubKey.ECC.Types as C
import Data.Array.Byte (ByteArray)
import qualified Data.ByteString as BS
import Data.Proxy (Proxy (..))
import GHC.Generics (Generic)
import NoThunks.Class (InspectHeap (..), NoThunks)
import Numeric.Natural (Natural)

data SimpleVRF

type H = ShortHash

curve :: C.Curve
curve = C.getCurveByName C.SEC_t113r1

-- C.curveSizeBits curve = 113 bits, 15 bytes

q :: Integer
q = C.ecc_n $ C.common_curve curve

newtype Point = ThunkyPoint C.Point
  deriving (Eq, Generic)
  deriving (NoThunks) via InspectHeap C.Point
  deriving newtype (NFData)

-- | Smart constructor for @Point@ that evaluates the wrapped 'C.Point' to
-- normal form. This is needed because 'C.Point' has a constructor with two
-- 'Integer' arguments that don't have bangs on them.
pattern Point :: C.Point -> Point
pattern Point p <- ThunkyPoint p
  where
    Point p = ThunkyPoint (force p)

{-# COMPLETE Point #-}

instance Show Point where
  show (Point p) = show p

instance ToCBOR Point where
  toCBOR (Point p) = toCBOR $ pointToMaybe p

instance FromCBOR Point where
  fromCBOR = Point . pointFromMaybe <$> fromCBOR

-- This isn't mathematically meaningful, but we want to be able to store Points in a Set
instance Ord Point where
  compare (Point p) (Point r) = compare (pointToMaybe p) (pointToMaybe r)

instance Semigroup Point where
  Point p <> Point r = Point $ C.pointAdd curve p r

instance Monoid Point where
  mempty = Point C.PointO
  mappend = (<>)

pointToMaybe :: C.Point -> Maybe (Integer, Integer)
pointToMaybe C.PointO = Nothing
pointToMaybe (C.Point x y) = Just (x, y)

pointFromMaybe :: Maybe (Integer, Integer) -> C.Point
pointFromMaybe Nothing = C.PointO
pointFromMaybe (Just (x, y)) = C.Point x y

pow :: Integer -> Point
pow = Point . C.pointBaseMul curve

pow' :: Point -> Integer -> Point
pow' (Point p) n = Point $ C.pointMul curve n p

h :: Encoding -> ByteString
h = hashToBytes . hashWithSerialiser @H id

hashedEncodingAsByteArray :: Encoding -> ByteArray
hashedEncodingAsByteArray = hashToByteArray . hashWithSerialiser @H id

h' :: Encoding -> Integer -> Point
h' enc l = pow $ mod (l * (toInteger . bytesToNatural $ h enc)) q

instance VRFAlgorithm SimpleVRF where
  --
  -- Key and signature types
  --

  newtype VerKeyVRF SimpleVRF = VerKeySimpleVRF Point
    deriving stock (Show, Eq, Generic)
    deriving newtype (NoThunks)
    deriving anyclass (NFData)

  newtype SignKeyVRF SimpleVRF = SignKeySimpleVRF C.PrivateNumber
    deriving stock (Show, Eq, Generic)
    deriving (NoThunks) via InspectHeap C.PrivateNumber
    deriving anyclass (NFData)

  data CertVRF SimpleVRF = CertSimpleVRF
    { certU :: !Point -- 15 byte point numbers, round up to 16
    , certC :: !Natural -- md5 hash, so 16 bytes
    , certS :: !Integer -- at most q, so 15 bytes, round up to 16
    }
    deriving stock (Show, Eq, Ord, Generic)
    deriving anyclass (NoThunks)
    deriving anyclass (NFData)

  --
  -- Metadata and basic key operations
  --

  algorithmNameVRF _ = "simple"

  deriveVerKeyVRF (SignKeySimpleVRF k) =
    VerKeySimpleVRF $ pow k

  --
  -- Core algorithm operations
  --

  type Signable SimpleVRF = SignableRepresentation

  evalVRF () a' sk@(SignKeySimpleVRF k) =
    let a = getSignableRepresentation a'
        u = h' (toCBOR a) k
        y = hashedEncodingAsByteArray $ toCBOR a <> toCBOR u
        VerKeySimpleVRF v = deriveVerKeyVRF sk

        r = toInteger (byteArrayToNatural y) `mod` q
        c = h $ toCBOR a <> toCBOR v <> toCBOR (pow r) <> toCBOR (h' (toCBOR a) r)
        s = mod (r + k * toInteger (bytesToNatural c)) q
     in (OutputVRF y, CertSimpleVRF u (bytesToNatural c) s)

  verifyVRF () (VerKeySimpleVRF v) a' cert =
    let a = getSignableRepresentation a'
        u = certU cert
        c = certC cert
        c' = -toInteger c
        s = certS cert
        o = hashedEncodingAsByteArray (toCBOR a <> toCBOR u)
        rhs =
          h $
            toCBOR a
              <> toCBOR v
              <> toCBOR (pow s <> pow' v c')
              <> toCBOR (h' (toCBOR a) s <> pow' u c')
     in if c == bytesToNatural rhs
          then Just (OutputVRF o)
          else Nothing

  sizeOutputVRF _ = hashSize (Proxy :: Proxy H)

  --
  -- Key generation
  --

  seedSizeVRF _ = 16 * 100 -- size of SEC_t113r1 * up to 100 iterations
  genKeyVRF seed =
    SignKeySimpleVRF
      (runMonadRandomWithSeed seed (C.scalarGenerate curve))

instance ToCBOR (VerKeyVRF SimpleVRF) where
  toCBOR = encodeFixedSized
  encodedSizeExpr _size = encodedVerKeyVRFSizeExpr

instance FromCBOR (VerKeyVRF SimpleVRF) where
  fromCBOR = decodeFixedSized

instance ToCBOR (SignKeyVRF SimpleVRF) where
  toCBOR = encodeFixedSized
  encodedSizeExpr _size = encodedSignKeyVRFSizeExpr

instance FromCBOR (SignKeyVRF SimpleVRF) where
  fromCBOR = decodeFixedSized

instance ToCBOR (CertVRF SimpleVRF) where
  toCBOR = encodeFixedSized
  encodedSizeExpr _size = encodedCertVRFSizeExpr

instance FromCBOR (CertVRF SimpleVRF) where
  fromCBOR = decodeFixedSized

-- All the integers here are 15 or 16 bytes big, we round up to 16.

instance FixedSizeCodec (VerKeyVRF SimpleVRF) where
  type FixedSize (VerKeyVRF SimpleVRF) = 32
  rawEncodeFixedSized (VerKeySimpleVRF (Point C.PointO)) =
    error "rawEncodeFixedSized: Point at infinity"
  rawEncodeFixedSized (VerKeySimpleVRF (Point (C.Point p1 p2))) =
    writeBinaryNatural 16 (fromInteger p1)
      <> writeBinaryNatural 16 (fromInteger p2)
  rawDecodeFixedSized bs = guardFixedSized bs $ do
    let p1 = toInteger (readBinaryNatural (BS.take 16 bs))
        p2 = toInteger (readBinaryNatural (BS.drop 16 bs))
    pure $! VerKeySimpleVRF (Point (C.Point p1 p2))
  {-# INLINE rawDecodeFixedSized #-}

instance FixedSizeCodec (SignKeyVRF SimpleVRF) where
  type FixedSize (SignKeyVRF SimpleVRF) = 16
  rawEncodeFixedSized (SignKeySimpleVRF sk) =
    writeBinaryNatural 16 (fromInteger sk)
  rawDecodeFixedSized bs = guardFixedSized bs $ do
    let sk = toInteger (readBinaryNatural bs)
    pure $! SignKeySimpleVRF sk
  {-# INLINE rawDecodeFixedSized #-}

instance FixedSizeCodec (CertVRF SimpleVRF) where
  type FixedSize (CertVRF SimpleVRF) = 64
  rawEncodeFixedSized (CertSimpleVRF (Point C.PointO) _ _) =
    error "rawEncodeFixedSized: Point at infinity"
  rawEncodeFixedSized (CertSimpleVRF (Point (C.Point p1 p2)) c s) =
    writeBinaryNatural 16 (fromInteger p1)
      <> writeBinaryNatural 16 (fromInteger p2)
      <> writeBinaryNatural 16 c
      <> writeBinaryNatural 16 (fromInteger s)
  rawDecodeFixedSized bs = do
    case splitsAt [16, 16, 16, 16] bs of
      [p1b, p2b, cb, sb] -> do
        let p1 = toInteger (readBinaryNatural p1b)
            p2 = toInteger (readBinaryNatural p2b)
            c = readBinaryNatural cb
            s = toInteger (readBinaryNatural sb)
        pure $! CertSimpleVRF (Point (C.Point p1 p2)) c s
      _ -> fail "CertVRF SimpleVRF: invalid size"
  {-# INLINE rawDecodeFixedSized #-}
