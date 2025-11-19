{-# LANGUAGE OverloadedStrings #-}

module HSBOM.Checker
    ( checkDependencies
    , isVulnerable
    ) where

import qualified Data.Text as T
import qualified Data.Version as V
import qualified Data.Set as Set
import Data.List (find)
import Data.Maybe (isJust)

import HSBOM.Types
import HSBOM.Database (getAdvisoriesForPackage)

-- | Check dependencies for vulnerabilities
-- Deduplicates matches by (dependency name, advisory ID)
checkDependencies :: SBOMDatabase -> [Dependency] -> [VulnerabilityMatch]
checkDependencies db deps = 
    let allMatches = concatMap (checkDependency db) deps
        deduplicated = deduplicateMatches allMatches
    in deduplicated

-- | Deduplicate vulnerability matches
deduplicateMatches :: [VulnerabilityMatch] -> [VulnerabilityMatch]
deduplicateMatches matches =
    let uniqueKeys = Set.empty
        (result, _) = foldr addUnique ([], uniqueKeys) matches
    in result
  where
    addUnique match (acc, seen) =
        let key = (depName $ vmDependency match, advId $ vmAdvisory match)
        in if Set.member key seen
           then (acc, seen)
           else (match : acc, Set.insert key seen)

-- | Check single dependency
checkDependency :: SBOMDatabase -> Dependency -> [VulnerabilityMatch]
checkDependency db dep =
    let advisories = getAdvisoriesForPackage (depName dep) db
        matches = concatMap (matchAdvisory dep) advisories
    in matches

-- | Match dependency against advisory
matchAdvisory :: Dependency -> Advisory -> [VulnerabilityMatch]
matchAdvisory dep adv =
    let affectedPkgs = filter (\pkg -> affectedPackageName pkg == depName dep) 
                              (advAffected adv)
        vulnerablePkgs = filter (isVulnerable dep) affectedPkgs
    in map (\pkg -> VulnerabilityMatch dep adv pkg) vulnerablePkgs

-- | Check if dependency is vulnerable
isVulnerable :: Dependency -> AffectedPackage -> Bool
isVulnerable dep pkg =
    -- If no version info, assume potentially vulnerable
    case depVersion dep of
        Nothing -> True
        Just ver -> any (versionInRange ver) (apVersions pkg)

-- | Check if version is in vulnerable range
versionInRange :: T.Text -> VersionRange -> Bool
versionInRange ver range =
    let introduced = vrIntroduced range
        fixed = vrFixed range
        checkIntroduced = case introduced of
            Nothing -> True
            Just intro -> compareVersions ver intro /= LT
        checkFixed = case fixed of
            Nothing -> True
            Just fix -> compareVersions ver fix == LT
    in checkIntroduced && checkFixed

-- | Compare version strings (simplified)
compareVersions :: T.Text -> T.Text -> Ordering
compareVersions v1 v2 = compare (T.unpack v1) (T.unpack v2)
