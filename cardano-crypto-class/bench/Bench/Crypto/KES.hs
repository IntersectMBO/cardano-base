{-# LANGUAGE AllowAmbiguousTypes #-}
{-# LANGUAGE FlexibleContexts #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE PolyKinds #-}
{-# LANGUAGE RankNTypes #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE TypeApplications #-}
{-# LANGUAGE TypeFamilies #-}
{-# LANGUAGE TypeOperators #-}

module Bench.Crypto.KES (
  benchmarks,
) where

import Data.Foldable (traverse_)
import Data.Maybe (fromJust)
import Data.Proxy

import Control.DeepSeq
import Control.Exception (evaluate)
import Data.IORef (newIORef, readIORef, writeIORef)

import Cardano.Crypto.DSIGN.Ed25519
import Cardano.Crypto.Hash.Blake2b
import Cardano.Crypto.KES.Class
import Cardano.Crypto.KES.CompactSum
import Cardano.Crypto.KES.Sum

import Cardano.Crypto.Libsodium as NaCl
import Cardano.Crypto.Libsodium.MLockedSeed
import Criterion
import qualified Data.ByteString as BS (ByteString, length)
import Data.Kind (Type)
import GHC.TypeLits (KnownNat)
import System.IO.Unsafe (unsafePerformIO)

import Bench.Crypto.BenchData

{- HLINT ignore "Use camelCase" -}

{-# NOINLINE testSeedML #-}
testSeedML :: forall n. KnownNat n => MLockedSeed n
testSeedML = MLockedSeed . unsafePerformIO $ NaCl.mlsbFromByteString testBytes

benchmarks :: Benchmark
benchmarks =
  bgroup
    "KES"
    [ bgroup
        ("msg_len:" <> show (BS.length msg))
        [ benchKES @Proxy @(Sum6KES Ed25519DSIGN Blake2b_256) Proxy "Sum6KES" msg
        , benchKES @Proxy @(Sum7KES Ed25519DSIGN Blake2b_256) Proxy "Sum7KES" msg
        , benchKES @Proxy @(CompactSum6KES Ed25519DSIGN Blake2b_256) Proxy "CompactSum6KES" msg
        , benchKES @Proxy @(CompactSum7KES Ed25519DSIGN Blake2b_256) Proxy "CompactSum7KES" msg
        ]
    | msg <- [typicalMsg, testBytes]
    ]

{-# NOINLINE benchKES #-}
benchKES ::
  forall (proxy :: forall k. k -> Type) v.
  ( UnsoundKESAlgorithm v
  , ContextKES v ~ ()
  , Signable v BS.ByteString
  , NFData (SignKeyKES v)
  , NFData (SigKES v)
  , NFData (VerKeyKES v)
  ) =>
  proxy v ->
  [Char] ->
  BS.ByteString ->
  Benchmark
benchKES _ lbl msg =
  bgroup
    lbl
    [ bench "genKey" $
        nfIO $
          genKeyKES @v testSeedML >>= forgetSignKeyKES @v
    , -- Every run gets its own copy of the signing key, which is forgotten
      -- in the cleanup. A key from 'env' is shared by all runs, so it must not
      -- be forgotten inside the timed action. The copy is deserialised rather
      -- than generated, because 'genKeyKES' is ~100x slower than 'signKES'.
      env (genSerialisedSignKey @v) $ \skBytes ->
        bench "signKES" $
          perRunEnvWithCleanup
            (deserialiseSignKey @v skBytes)
            forgetSignKeyKES
            (\signKey -> signKES @v () 0 msg signKey >>= evaluate . force)
    , let prepSignedEnv = do
            signKey <- genKeyKES @v testSeedML
            verKey <- deriveVerKeyKES signKey
            sig <- signKES @v () 0 msg signKey
            forgetSignKeyKES signKey
            pure (verKey, sig)
       in env prepSignedEnv $ \ ~(verKey, sig) ->
            bench "verifyKES" $
              nf (verifyKES @v () verKey 0 msg) sig
    , -- The updated key is stashed in an 'IORef' so that it can be forgotten
      -- in the cleanup, outside of the measured time.
      env (genSerialisedSignKey @v) $ \skBytes ->
        bench "updateKES" $
          perRunEnvWithCleanup
            ((,) <$> deserialiseSignKey @v skBytes <*> newIORef Nothing)
            ( \(signKey, ref) -> do
                forgetSignKeyKES signKey
                readIORef ref >>= traverse_ forgetSignKeyKES
            )
            ( \(signKey, ref) ->
                updateKES () signKey 0 >>= evaluate . force >>= writeIORef ref
            )
    ]

-- | A signing key generated from 'testSeedML', serialised so that each
-- benchmark run can cheaply make its own copy with 'deserialiseSignKey'.
genSerialisedSignKey :: forall v. UnsoundKESAlgorithm v => IO BS.ByteString
genSerialisedSignKey = do
  signKey <- genKeyKES @v testSeedML
  rawSerialiseSignKeyKES signKey <* forgetSignKeyKES signKey

deserialiseSignKey :: forall v. UnsoundKESAlgorithm v => BS.ByteString -> IO (SignKeyKES v)
deserialiseSignKey = fmap fromJust . rawDeserialiseSignKeyKES
