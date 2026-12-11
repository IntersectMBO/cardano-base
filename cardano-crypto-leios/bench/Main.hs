{-# LANGUAGE TypeApplications #-}

-- | Benchmarks for building and verifying a 'LeiosCert' on a committee of
-- CIP-164's recommended size, sweeping how many seats signed.
module Main (main) where

import Cardano.Crypto.DSIGN (signDSIGN)
import Cardano.Crypto.Leios (
  LeiosCommittee,
  LeiosSeatId (..),
  LeiosSignature,
  Weight,
  aggregateLeiosCert,
  verifyLeiosCert,
 )
import Criterion.Main (Benchmark, bench, bgroup, defaultMain, env, nf)
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import qualified Data.Map.Strict as Map
import Data.Ratio ((%))
import Data.Word (Word16)
import Test.Cardano.Crypto.Leios.Gen (
  TestSeatType (..),
  generateWith,
  mkCommitteeFromTestSeats,
 )
import Test.QuickCheck (choose, vectorOf)

main :: IO ()
main =
  defaultMain
    [ env (pure mkCommittee) $ \ ~(committee, sigs) ->
        bgroup
          ("LeiosCert/committee=" <> show committeeSize)
          [benchSigners committee sigs k | k <- signerCounts]
    ]

-- | CIP-164's recommended @committeeSize@.
committeeSize :: Int
committeeSize = 900

-- | One seat, 10%, 25%, 50%, 75% and all of the committee.
signerCounts :: [Int]
signerCounts = 1 : [committeeSize * p `div` 100 | p <- [10, 25, 50, 75, 100]]

-- | Stands in for the 32-byte announcing block hash the committee signs.
message :: ByteString
message = BS.replicate 32 0xab

-- | A committee weighted by stake shares, as the ledger seats it, and every
-- seat's signature over 'message'.
mkCommittee :: (LeiosCommittee, [(LeiosSeatId, LeiosSignature)])
mkCommittee =
  (committee, zip seatIds [signDSIGN () message sk | sk <- keys])
  where
    (keys, committee) = mkCommitteeFromTestSeats [(WithKey, w) | w <- weights]

    seatIds = [LeiosSeatId (fromIntegral @Int @Word16 i) | i <- [0 .. committeeSize - 1]]

    weights :: [Weight]
    weights = [s % total | s <- stakes]

    total = sum stakes

    -- Lovelace stakes from 1k to 100M ada.
    stakes = vectorOf committeeSize (choose (10 ^ (9 :: Int), 10 ^ (14 :: Int))) `generateWith` (0 :: Int)

-- | Build and verify a cert signed by the first @k@ seats.
benchSigners :: LeiosCommittee -> [(LeiosSeatId, LeiosSignature)] -> Int -> Benchmark
benchSigners committee sigs k =
  env setup $ \ ~(signed, cert) ->
    bgroup
      ("signers=" <> show k)
      [ bench "aggregateLeiosCert" $ nf (aggregateLeiosCert committee) signed
      , -- No weight threshold, so every signer count runs the pairing check.
        bench "verifyLeiosCert" $ nf (verifyLeiosCert committee 0 message) cert
      ]
  where
    setup = do
      let signed = Map.fromList (take k sigs)
      cert <- either (fail . show) pure (aggregateLeiosCert committee signed)
      _ <- either (fail . show) pure (verifyLeiosCert committee 0 message cert)
      pure (signed, cert)
