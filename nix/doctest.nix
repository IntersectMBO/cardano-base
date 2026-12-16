# Provide a custom-built doctest that's compatible with haskell.nix

{ config, nixpkgs }:

let
  doctest = nixpkgs.haskell-nix.hackage-package {
    name = "doctest";
    version = "0.25.0";
    inherit (config) compiler-nix-name;
    # ghc-paths-0.1.0.13 switched to `build-type: Hooks` (setup-depends
    # Cabal >= 3.16), and haskell.nix then fails to compile its Setup.hs:
    # "Ambiguous module name `Distribution.Simple'" between GHC's boot Cabal
    # and Cabal-3.16. Without an index-state this hackage-package uses the
    # latest index hackage.nix knows, so pin ghc-paths explicitly.
    cabalProjectLocal = ''
      constraints: ghc-paths < 0.1.0.13
    '';
    modules = [{
      packages = {
        # This enables doctest to find ghc etc. via environment variables
        ghc-paths.patches = nixpkgs.haskellPackages.ghc-paths.patches;
      };
    }];
  };
in { doctest = doctest.getComponent "exe:doctest"; }
