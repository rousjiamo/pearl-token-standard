import { CAT20ClosedMinter } from './contracts/cat20/minters/cat20ClosedMinter.js';
import { CAT20OpenMinter } from './contracts/cat20/minters/cat20OpenMinter.js';
import { CAT20 } from './contracts/cat20/cat20.js';
import { CAT20StateLib } from './contracts/cat20/cat20State.js';
import { CAT20Guard1TokenType } from './contracts/cat20/cat20Guard1TokenType.js';
import { CAT20Guard2TokenTypes } from './contracts/cat20/cat20Guard2TokenTypes.js';
import { CAT20GuardStateLib } from './contracts/cat20/cat20GuardState.js';

import { CAT721ClosedMinter } from './contracts/cat721/minters/cat721ClosedMinter.js';
import { CAT721OpenMinter } from './contracts/cat721/minters/cat721OpenMinter.js';
import { CAT721 } from './contracts/cat721/cat721.js';
import { CAT721StateLib } from './contracts/cat721/cat721State.js';
import { CAT721Guard } from './contracts/cat721/cat721Guard.js';
import { CAT721GuardStateLib } from './contracts/cat721/cat721GuardState.js';

import ftClosedMinter from '../artifacts/cat20/minters/cat20ClosedMinter.json';
import ftOpenMinter from '../artifacts/cat20/minters/cat20OpenMinter.json';
import ft from '../artifacts/cat20/cat20.json';
import ftStateLib from '../artifacts/cat20/cat20State.json';
import ftGuard1TokenType from '../artifacts/cat20/cat20Guard1TokenType.json';
import ftGuard2TokenTypes from '../artifacts/cat20/cat20Guard2TokenTypes.json';
import ftGuardStateLib from '../artifacts/cat20/cat20GuardState.json';

import nftClosedMinter from '../artifacts/cat721/minters/cat721ClosedMinter.json';
import nftOpenMinter from '../artifacts/cat721/minters/cat721OpenMinter.json';
import nft from '../artifacts/cat721/cat721.json';
import nftStateLib from '../artifacts/cat721/cat721State.json';
import nftGuard from '../artifacts/cat721/cat721Guard.json';
import nftGuardStateLib from '../artifacts/cat721/cat721GuardState.json';

export function loadArtifacts() {
    // ft minter
    CAT20ClosedMinter.loadArtifact(ftClosedMinter);
    CAT20OpenMinter.loadArtifact(ftOpenMinter);
    // ft
    CAT20.loadArtifact(ft);
    CAT20StateLib.loadArtifact(ftStateLib);
    CAT20Guard1TokenType.loadArtifact(ftGuard1TokenType);
    CAT20Guard2TokenTypes.loadArtifact(ftGuard2TokenTypes);
    CAT20GuardStateLib.loadArtifact(ftGuardStateLib);
    // nft minter
    CAT721ClosedMinter.loadArtifact(nftClosedMinter);
    CAT721OpenMinter.loadArtifact(nftOpenMinter);
    // nft
    CAT721.loadArtifact(nft);
    CAT721StateLib.loadArtifact(nftStateLib);
    CAT721Guard.loadArtifact(nftGuard);
    CAT721GuardStateLib.loadArtifact(nftGuardStateLib);
}