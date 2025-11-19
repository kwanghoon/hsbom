{-# LANGUAGE OverloadedStrings #-}

module HSBOM.CheckerSpec (spec) where

import Test.Hspec
import HSBOM.Types
import HSBOM.Checker
import HSBOM.Database

spec :: Spec
spec = do
    describe "versionInRange" $ do
        it "checks if version is in vulnerable range" $ do
            let range1 = VersionRange (Just "1.0.0") (Just "2.0.0")
            versionInRange "1.5.0" range1 `shouldBe` True
            versionInRange "0.9.0" range1 `shouldBe` False
            versionInRange "2.0.0" range1 `shouldBe` False
            
        it "handles open-ended ranges" $ do
            let range2 = VersionRange (Just "1.0.0") Nothing
            versionInRange "1.5.0" range2 `shouldBe` True
            versionInRange "0.9.0" range2 `shouldBe` False
